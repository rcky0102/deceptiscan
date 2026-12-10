from flask import (
    Blueprint,
    current_app,
    flash,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.services.auth_service import (
    AccountError,
    authenticate_account,
    complete_google_link,
    complete_google_oauth,
    complete_mfa_login,
    complete_profile_setup,
    get_pending_oauth,
    register_account,
    start_google_oauth,
)
from app.services.profile_service import (
    EMAIL_MAX_LENGTH,
    EMAIL_PATTERN,
    session_user,
    validate_password,
    validate_profile_fields,
)
from app.services.text import clean_text
from app.services.security_store import (
    check_login_cooldown,
    record_failed_login,
    record_login_success,
)

auth_bp = Blueprint("auth", __name__)

OAUTH_ERRORS = {
    "expired": "Your Google sign-in expired. Please try again.",
    "cancelled": "Google sign-in was cancelled. Please try again.",
}


def dashboard_endpoint(user):
    return "dashboard.admin" if user.get("role") == "admin" else "dashboard.analyst"


def _field(name):
    return clean_text(request.form.get(name))


def _render_login_error(message):
    return (
        render_template(
            "auth/login.html",
            error=message,
            form={},
            registered=False,
            confirmation_required=False,
        ),
        400,
    )


def _store_auth_tokens(result):
    if result.access_token:
        session["access_token"] = result.access_token
    if result.refresh_token:
        session["refresh_token"] = result.refresh_token


def _client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return (request.remote_addr or "")[:64]


def _user_agent():
    return (request.headers.get("User-Agent") or "")[:512]


def _cooldown_response(message, retry_after):
    response = make_response(
        _login_template(error=message, cooldown_remaining=retry_after)
    )
    response.status_code = 429
    response.headers["Retry-After"] = str(max(1, int(retry_after or 1)))
    response.headers["Cache-Control"] = "no-store"
    return response


def _login_template(*, error=None, cooldown_remaining=0):
    return render_template(
        "auth/login.html",
        error=error,
        form=request.form,
        registered=request.args.get("registered") == "1",
        confirmation_required=request.args.get("confirm") == "1",
        cooldown_remaining=cooldown_remaining,
    )


def _begin_mfa_challenge(result, *, remember):
    """Park the aal1 session until the authenticator code is verified."""
    session.clear()
    session["mfa_pending"] = {
        "access_token": result.access_token,
        "refresh_token": result.refresh_token,
        "factor_id": result.mfa_factor_id,
        "user_id": result.profile.id,
        "email": result.email,
        "remember": bool(remember),
    }
    return redirect(url_for("auth.mfa_verify"))


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    current_user = session.get("user")
    if current_user:
        return redirect(url_for(dashboard_endpoint(current_user)))
    if session.get("mfa_pending"):
        return redirect(url_for("auth.mfa_verify"))

    error = OAUTH_ERRORS.get(request.args.get("oauth_error", ""))

    if request.method == "POST":
        email = _field("email").lower()
        password = request.form.get("password") or ""

        if not email or not password or len(email) > EMAIL_MAX_LENGTH:
            error = "Enter your email and password."
        else:
            cooldown = None
            try:
                cooldown = check_login_cooldown(email)
            except Exception:
                current_app.logger.warning(
                    "Could not check the sign-in cooldown", exc_info=True
                )

            if cooldown and cooldown["locked"]:
                return _cooldown_response(
                    (
                        "Too many failed sign-in attempts. "
                        "Sign-in is temporarily paused."
                    ),
                    cooldown["retry_after"],
                )

            try:
                result = authenticate_account(email=email, password=password)
            except AccountError as exc:
                error = str(exc)
                cooldown_remaining = 0
                try:
                    failure = record_failed_login(
                        email=email,
                        ip_address=_client_ip(),
                        user_agent=_user_agent(),
                    )
                except Exception:
                    current_app.logger.warning(
                        "Could not record the failed sign-in", exc_info=True
                    )
                else:
                    if failure["locked"]:
                        cooldown_remaining = failure["retry_after"]
                        error = (
                            "Too many failed sign-in attempts. "
                            "Sign-in is temporarily paused."
                        )

                if cooldown_remaining:
                    return _cooldown_response(error, cooldown_remaining)
            else:
                try:
                    record_login_success(
                        email=email,
                        access_token=result.access_token,
                        refresh_token=result.refresh_token,
                        ip_address=_client_ip(),
                        user_agent=_user_agent(),
                    )
                except Exception:
                    current_app.logger.warning(
                        "Could not clear the sign-in attempt counter",
                        exc_info=True,
                    )

                if result.mfa_factor_id:
                    return _begin_mfa_challenge(
                        result,
                        remember=bool(request.form.get("remember")),
                    )
                session.clear()
                _store_auth_tokens(result)
                session["user"] = session_user(result.profile, result.email)
                session.permanent = bool(request.form.get("remember"))
                return redirect(url_for(dashboard_endpoint(session["user"])))

    return _login_template(error=error)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    error = None

    if request.method == "POST":
        first_name = _field("first_name")
        middle_name = _field("middle_name") or None
        last_name = _field("last_name")
        email = _field("email").lower()
        contact = _field("contact")
        region = _field("region")
        province = _field("province")
        city = _field("city")
        barangay = _field("barangay")
        street_address = _field("street_address")
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        accepted_nda = request.form.get("nda")

        error = validate_profile_fields(
            first_name=first_name,
            last_name=last_name,
            contact=contact,
            region=region,
            province=province,
            city=city,
            barangay=barangay,
            street_address=street_address,
        )

        if error is None and (
            not EMAIL_PATTERN.match(email) or len(email) > EMAIL_MAX_LENGTH
        ):
            error = "Enter a valid email address."
        if error is None:
            error = validate_password(password)
        if error is None and password != confirm_password:
            error = "The passwords do not match."
        if error is None and not accepted_nda:
            error = "You must agree to the Non-Disclosure Agreement to continue."

        if error is None:
            try:
                result = register_account(
                    email=email,
                    password=password,
                    first_name=first_name,
                    middle_name=middle_name,
                    last_name=last_name,
                    contact=contact,
                    region=region,
                    province=province,
                    city=city,
                    barangay=barangay,
                    street_address=street_address,
                )
            except AccountError as exc:
                error = str(exc)
            else:
                params = {"registered": 1}
                if result.confirmation_required:
                    params["confirm"] = 1
                return redirect(url_for("auth.login", **params))

    return render_template("auth/register.html", error=error, form=request.form)


@auth_bp.get("/auth/google")
def google_login():
    redirect_to = current_app.config.get(
        "OAUTH_REDIRECT_URL"
    ) or url_for("auth.oauth_callback", _external=True)

    try:
        authorization_url = start_google_oauth(
            session,
            redirect_to=redirect_to,
        )
    except AccountError as exc:
        return _render_login_error(str(exc))

    return redirect(authorization_url)


@auth_bp.get("/auth/callback")
def oauth_callback():
    linking = bool(session.pop("google_link_pending", False))
    if not session.get("user"):
        linking = False
    oauth_error = request.args.get("error_description") or request.args.get("error")
    if oauth_error:
        if linking:
            flash("Google connection was cancelled.", "error")
            return redirect(url_for("profile.edit"))
        return _render_login_error(
            "Google sign-in was cancelled. Please try again."
        )

    auth_code = request.args.get("code")
    if not auth_code:
        if linking:
            flash("Google did not return an authorization code.", "error")
            return redirect(url_for("profile.edit"))
        return _render_login_error(
            "Google sign-in did not return an authorization code."
        )

    if linking:
        try:
            complete_google_link(session, auth_code=auth_code)
        except AccountError as exc:
            flash(str(exc), "error")
        else:
            flash(
                "Google account connected. You can now sign in with Google.",
                "success",
            )
        return redirect(url_for("profile.edit"))

    try:
        result = complete_google_oauth(session, auth_code=auth_code)
    except AccountError as exc:
        return _render_login_error(str(exc))

    if result.setup_token:
        session["oauth_setup"] = result.setup_token
        return redirect(url_for("auth.complete_profile"))

    if result.mfa_factor_id:
        return _begin_mfa_challenge(result, remember=True)

    session.clear()
    _store_auth_tokens(result)
    session["user"] = session_user(result.profile, result.email)
    session.permanent = True
    return redirect(url_for(dashboard_endpoint(session["user"])))


@auth_bp.get("/register/complete")
def complete_profile():
    pending = get_pending_oauth(session.get("oauth_setup"))
    if pending is None:
        session.pop("oauth_setup", None)
        return redirect(url_for("auth.login", oauth_error="expired"))

    return render_template(
        "auth/complete_profile.html",
        form={},
        pending=pending,
    )


@auth_bp.post("/register/complete")
def complete_profile_submit():
    token = session.get("oauth_setup")
    pending = get_pending_oauth(token)
    if pending is None:
        session.pop("oauth_setup", None)
        return redirect(url_for("auth.login", oauth_error="expired"))

    first_name = _field("first_name")
    middle_name = _field("middle_name") or None
    last_name = _field("last_name")
    contact = _field("contact")
    region = _field("region")
    province = _field("province")
    city = _field("city")
    barangay = _field("barangay")
    street_address = _field("street_address")
    accepted_terms = request.form.get("terms")

    error = validate_profile_fields(
        first_name=first_name,
        last_name=last_name,
        contact=contact,
        region=region,
        province=province,
        city=city,
        barangay=barangay,
        street_address=street_address,
    )

    if error is None and not accepted_terms:
        error = "Accept the terms to continue."

    if error is not None:
        return render_template(
            "auth/complete_profile.html",
            error=error,
            form=request.form,
            pending=pending,
        )

    try:
        result = complete_profile_setup(
            token=token,
            first_name=first_name,
            middle_name=middle_name,
            last_name=last_name,
            contact=contact,
            region=region,
            province=province,
            city=city,
            barangay=barangay,
            street_address=street_address,
        )
    except AccountError as exc:
        return render_template(
            "auth/complete_profile.html",
            error=str(exc),
            form=request.form,
            pending=pending,
        )

    session.clear()
    _store_auth_tokens(result)
    session["user"] = session_user(result.profile, result.email)
    session.permanent = True
    return redirect(url_for(dashboard_endpoint(session["user"])))


@auth_bp.route("/auth/mfa", methods=["GET", "POST"])
def mfa_verify():
    pending = session.get("mfa_pending")
    if not pending:
        return redirect(url_for("auth.login"))

    error = None
    if request.method == "POST":
        code = clean_text(request.form.get("code"))
        try:
            result = complete_mfa_login(session, code=code)
        except AccountError as exc:
            error = str(exc)
        else:
            remember = bool(pending.get("remember"))
            session.clear()
            _store_auth_tokens(result)
            session["user"] = session_user(result.profile, result.email)
            session.permanent = remember
            return redirect(url_for(dashboard_endpoint(session["user"])))

    return render_template(
        "auth/mfa.html",
        error=error,
        email=pending.get("email", ""),
    )


@auth_bp.post("/auth/mfa/cancel")
def mfa_cancel():
    session.pop("mfa_pending", None)
    return redirect(url_for("auth.login"))


@auth_bp.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
