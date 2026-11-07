import re

from flask import (
    Blueprint,
    current_app,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.services.auth_service import (
    AccountError,
    authenticate_account,
    complete_google_oauth,
    complete_profile_setup,
    get_pending_oauth,
    register_account,
    start_google_oauth,
)

auth_bp = Blueprint("auth", __name__)

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

OAUTH_ERRORS = {
    "expired": "Your Google sign-in expired. Please try again.",
    "cancelled": "Google sign-in was cancelled. Please try again.",
}


def dashboard_endpoint(user):
    return "dashboard.admin" if user.get("role") == "admin" else "dashboard.analyst"


def _field(name):
    return (request.form.get(name) or "").strip()


def _valid_contact(contact):
    digits = re.sub(r"\D", "", contact)
    return 7 <= len(digits) <= 15


def _validate_profile_fields(
    *,
    first_name,
    last_name,
    contact,
    region,
    province,
    city,
    barangay,
    street_address,
):
    if len(first_name) < 2:
        return "Enter your first name."
    if len(last_name) < 2:
        return "Enter your last name."
    if not _valid_contact(contact):
        return "Enter a valid contact number."
    if not region or not province or not city or not barangay:
        return "Select your complete address."
    if not street_address:
        return "Enter your street address."
    return None


def _initials(profile):
    first = (profile.first_name or "").strip()[:1]
    last = (profile.last_name or "").strip()[:1]
    return (first + last).upper() or "DS"


def _session_user(profile, email):
    return {
        "id": profile.id,
        "name": profile.full_name or email,
        "email": email,
        "initials": _initials(profile),
        "role": profile.role,
        "role_label": "Administrator" if profile.role == "admin" else "Analyst",
    }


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


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    current_user = session.get("user")
    if current_user:
        return redirect(url_for(dashboard_endpoint(current_user)))

    error = OAUTH_ERRORS.get(request.args.get("oauth_error", ""))

    if request.method == "POST":
        email = _field("email").lower()
        password = request.form.get("password") or ""

        if not email or not password:
            error = "Enter your email and password."
        else:
            try:
                result = authenticate_account(email=email, password=password)
            except AccountError as exc:
                error = str(exc)
            else:
                session.clear()
                session["user"] = _session_user(result.profile, result.email)
                session.permanent = bool(request.form.get("remember"))
                return redirect(url_for(dashboard_endpoint(session["user"])))

    return render_template(
        "auth/login.html",
        error=error,
        form=request.form,
        registered=request.args.get("registered") == "1",
        confirmation_required=request.args.get("confirm") == "1",
    )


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
        accepted_terms = request.form.get("terms")

        error = _validate_profile_fields(
            first_name=first_name,
            last_name=last_name,
            contact=contact,
            region=region,
            province=province,
            city=city,
            barangay=barangay,
            street_address=street_address,
        )

        if error is None and not EMAIL_PATTERN.match(email):
            error = "Enter a valid email address."
        if error is None and len(password) < 8:
            error = "Use at least 8 characters for your password."
        if error is None and password != confirm_password:
            error = "The passwords do not match."
        if error is None and not accepted_terms:
            error = "Accept the terms to continue."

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
    oauth_error = request.args.get("error_description") or request.args.get("error")
    if oauth_error:
        return _render_login_error(
            "Google sign-in was cancelled. Please try again."
        )

    auth_code = request.args.get("code")
    if not auth_code:
        return _render_login_error(
            "Google sign-in did not return an authorization code."
        )

    try:
        result = complete_google_oauth(session, auth_code=auth_code)
    except AccountError as exc:
        return _render_login_error(str(exc))

    if result.setup_token:
        session["oauth_setup"] = result.setup_token
        return redirect(url_for("auth.complete_profile"))

    session.clear()
    session["user"] = _session_user(result.profile, result.email)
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

    error = _validate_profile_fields(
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
    session["user"] = _session_user(result.profile, result.email)
    session.permanent = True
    return redirect(url_for(dashboard_endpoint(session["user"])))


@auth_bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
