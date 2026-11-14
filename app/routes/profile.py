"""Signed-in user's own profile page."""

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.models import Profile, ProfileError
from app.services.avatar_service import (
    AvatarError,
    remove_avatar,
    upload_avatar,
)
from app.services.auth_service import (
    AccountError,
    begin_mfa_enrollment,
    disable_mfa,
    google_account_status,
    mfa_status,
    start_google_link,
    supabase_for_session,
    unlink_google,
    verify_mfa_enrollment,
)
from app.services.profile_service import session_user, validate_profile_fields

profile_bp = Blueprint("profile", __name__, url_prefix="/profile")


def _current_profile():
    user = session.get("user")
    if not user:
        return None, None, redirect(url_for("auth.login"))

    client = supabase_for_session(session)
    if client is None:
        session.clear()
        return None, None, redirect(url_for("auth.login"))

    profile = Profile.get(user["id"], client=client)
    if profile is None:
        session.clear()
        return None, None, redirect(url_for("auth.login"))

    return client, profile, None


@profile_bp.get("/")
def edit():
    client, profile, response = _current_profile()
    if response is not None:
        return response

    user = session_user(profile, session["user"].get("email", ""))
    session["user"] = user

    return render_template(
        "profile/edit.html",
        user=user,
        profile=profile,
        form={},
        saved=request.args.get("saved") == "1",
        google=google_account_status(session),
        mfa=mfa_status(session),
    )


@profile_bp.post("/")
def save():
    client, profile, response = _current_profile()
    if response is not None:
        return response

    first_name = (request.form.get("first_name") or "").strip()
    middle_name = (request.form.get("middle_name") or "").strip() or None
    last_name = (request.form.get("last_name") or "").strip()
    contact = (request.form.get("contact") or "").strip()
    region = (request.form.get("region") or "").strip()
    province = (request.form.get("province") or "").strip()
    city = (request.form.get("city") or "").strip()
    barangay = (request.form.get("barangay") or "").strip()
    street_address = (request.form.get("street_address") or "").strip()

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

    if error is None:
        try:
            profile = Profile.update(
                profile.id,
                client=client,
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
        except ProfileError as exc:
            error = str(exc) or "Check your profile details and try again."
        except Exception:
            current_app.logger.exception(
                "Could not update profile %s", profile.id
            )
            error = "Your profile could not be saved. Please try again."
        else:
            session["user"] = session_user(
                profile, session["user"].get("email", "")
            )
            return redirect(url_for("profile.edit", saved=1))

    user = session_user(profile, session["user"].get("email", ""))

    return render_template(
        "profile/edit.html",
        user=user,
        profile=profile,
        form=request.form,
        error=error,
        google=google_account_status(session),
        mfa=mfa_status(session),
    )


@profile_bp.post("/avatar")
def save_avatar():
    client, profile, response = _current_profile()
    if response is not None:
        return response

    try:
        profile = upload_avatar(
            client, profile, request.files.get("avatar")
        )
    except AvatarError as exc:
        flash(str(exc), "error")
    except Exception:
        current_app.logger.exception(
            "Could not upload avatar for profile %s", profile.id
        )
        flash(
            "Your profile picture could not be uploaded. Please try again.",
            "error",
        )
    else:
        session["user"] = session_user(
            profile, session["user"].get("email", "")
        )
        flash("Your profile picture has been updated.", "success")

    return redirect(url_for("profile.edit"))


@profile_bp.post("/avatar/remove")
def delete_avatar():
    client, profile, response = _current_profile()
    if response is not None:
        return response

    try:
        profile = remove_avatar(client, profile)
    except AvatarError as exc:
        flash(str(exc), "error")
    except Exception:
        current_app.logger.exception(
            "Could not remove avatar for profile %s", profile.id
        )
        flash(
            "Your profile picture could not be removed. Please try again.",
            "error",
        )
    else:
        session["user"] = session_user(
            profile, session["user"].get("email", "")
        )
        flash("Your profile picture has been removed.", "success")

    return redirect(url_for("profile.edit"))


@profile_bp.get("/google/connect")
def connect_google():
    _client, _profile, response = _current_profile()
    if response is not None:
        return response

    redirect_to = current_app.config.get(
        "OAUTH_REDIRECT_URL"
    ) or url_for("auth.oauth_callback", _external=True)

    try:
        authorization_url = start_google_link(
            session, redirect_to=redirect_to
        )
    except AccountError as exc:
        flash(str(exc), "error")
        return redirect(url_for("profile.edit"))

    session["google_link_pending"] = True
    return redirect(authorization_url)


@profile_bp.post("/google/disconnect")
def disconnect_google():
    _client, _profile, response = _current_profile()
    if response is not None:
        return response

    try:
        unlink_google(session)
    except AccountError as exc:
        flash(str(exc), "error")
    else:
        flash(
            "Google account disconnected. Your email and password still work.",
            "success",
        )

    return redirect(url_for("profile.edit"))


@profile_bp.post("/2fa/enroll")
def enroll_mfa():
    _client, profile, response = _current_profile()
    if response is not None:
        return response

    try:
        setup = begin_mfa_enrollment(session)
    except AccountError as exc:
        flash(str(exc), "error")
        return redirect(url_for("profile.edit"))

    user = session_user(profile, session["user"].get("email", ""))
    return render_template(
        "profile/mfa_setup.html",
        user=user,
        profile=profile,
        setup=setup,
        error=None,
    )


@profile_bp.post("/2fa/verify")
def verify_mfa():
    _client, profile, response = _current_profile()
    if response is not None:
        return response

    factor_id = (request.form.get("factor_id") or "").strip()
    code = (request.form.get("code") or "").strip()

    try:
        verify_mfa_enrollment(session, factor_id=factor_id, code=code)
    except AccountError as exc:
        user = session_user(profile, session["user"].get("email", ""))
        return render_template(
            "profile/mfa_setup.html",
            user=user,
            profile=profile,
            setup={"factor_id": factor_id, "qr_code": None, "secret": None},
            error=str(exc),
        )

    flash(
        "Two-factor authentication is on. You will be asked for a code when "
        "you sign in.",
        "success",
    )
    return redirect(url_for("profile.edit"))


@profile_bp.post("/2fa/disable")
def disable_mfa_route():
    _client, _profile, response = _current_profile()
    if response is not None:
        return response

    code = (request.form.get("code") or "").strip()

    try:
        disable_mfa(session, code=code)
    except AccountError as exc:
        flash(str(exc), "error")
    else:
        flash(
            "Two-factor authentication has been disabled for your account.",
            "success",
        )

    return redirect(url_for("profile.edit"))
