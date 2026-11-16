"""Account registration and sign-in backed by Supabase Auth."""

from __future__ import annotations

import base64
import io
import logging
import secrets
import threading
import time
from dataclasses import dataclass, field

import segno
from supabase import ClientOptions, create_client
from supabase_auth import SyncSupportedStorage

from app.config.supabase import (
    SUPABASE_KEY,
    SUPABASE_SERVICE_KEY,
    SUPABASE_URL,
    create_supabase_client,
    supabase,
)
from app.models import Profile, admin_contact
from app.services.text import FIELD_LIMITS, sanitize_text

__all__ = [
    "AccountError",
    "AuthResult",
    "OAuthSignInResult",
    "PendingOAuth",
    "RegistrationResult",
    "authenticate_account",
    "begin_mfa_enrollment",
    "complete_google_link",
    "complete_google_oauth",
    "complete_mfa_login",
    "complete_profile_setup",
    "disable_mfa",
    "get_pending_oauth",
    "google_account_status",
    "mfa_status",
    "register_account",
    "start_google_link",
    "start_google_oauth",
    "supabase_for_session",
    "unlink_google",
    "verify_mfa_enrollment",
]

logger = logging.getLogger(__name__)


class AccountError(Exception):
    """A user-facing account error."""


@dataclass(frozen=True)
class AuthResult:
    profile: Profile
    email: str
    access_token: str | None = None
    refresh_token: str | None = None
    mfa_factor_id: str | None = None


@dataclass(frozen=True)
class RegistrationResult:
    profile: Profile | None
    confirmation_required: bool = False


@dataclass(frozen=True)
class OAuthSignInResult:
    profile: Profile | None
    email: str
    setup_token: str | None = None
    first_name: str = ""
    last_name: str = ""
    access_token: str | None = None
    refresh_token: str | None = None
    mfa_factor_id: str | None = None


@dataclass(frozen=True)
class PendingOAuth:
    user_id: str
    email: str
    first_name: str
    last_name: str
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_at: float


class FlaskSessionStorage(SyncSupportedStorage):
    """Store Supabase PKCE values in the signed Flask session."""

    _PREFIX = "sb_oauth_"

    def __init__(self, flask_session) -> None:
        self._session = flask_session

    def get_item(self, key: str) -> str | None:
        return self._session.get(f"{self._PREFIX}{key}")

    def set_item(self, key: str, value: str) -> None:
        self._session[f"{self._PREFIX}{key}"] = value

    def remove_item(self, key: str) -> None:
        self._session.pop(f"{self._PREFIX}{key}", None)


_PENDING_TTL = 15 * 60
_pending_oauth: dict[str, PendingOAuth] = {}
_pending_lock = threading.Lock()


def _prune_pending_locked() -> None:
    now = time.time()
    for token, pending in list(_pending_oauth.items()):
        if pending.expires_at <= now:
            _pending_oauth.pop(token, None)


def _oauth_client(flask_session):
    options = ClientOptions(
        storage=FlaskSessionStorage(flask_session),
        persist_session=False,
        auto_refresh_token=False,
        flow_type="pkce",
    )
    return create_client(SUPABASE_URL, SUPABASE_KEY, options=options)


def _session_client():
    options = ClientOptions(
        persist_session=False,
        auto_refresh_token=False,
        flow_type="pkce",
    )
    return create_client(SUPABASE_URL, SUPABASE_KEY, options=options)


def supabase_for_session(flask_session):
    """Return a Supabase client authenticated with the Flask session tokens.

    Refreshed tokens are written back to the Flask session. Returns ``None``
    when the session has no usable Supabase credentials.
    """
    access_token = flask_session.get("access_token")
    refresh_token = flask_session.get("refresh_token")

    if not access_token or not refresh_token:
        return None

    client = _session_client()

    try:
        response = client.auth.set_session(access_token, refresh_token)
    except Exception:
        logger.warning("Could not restore the Supabase session", exc_info=True)
        return None

    refreshed = getattr(response, "session", None)
    if refreshed is not None:
        flask_session["access_token"] = refreshed.access_token
        flask_session["refresh_token"] = refreshed.refresh_token

    # Ensure PostgREST queries carry the user's JWT so row level security
    # scopes them to the signed-in user even when no refresh was needed.
    active_token = refreshed.access_token if refreshed is not None else access_token
    try:
        client.postgrest.auth(active_token)
    except Exception:
        pass

    return client


def _disabled_account_message() -> str:
    """Build the sign-in error shown to a disabled account."""
    message = "This account has been disabled."
    try:
        admin = admin_contact(client=supabase)
    except Exception:
        logger.warning("Could not load the administrator contact", exc_info=True)
        admin = None

    if admin:
        return f"{message} Contact an administrator to appeal: {admin}."

    return f"{message} Contact an administrator to appeal."


def _friendly_auth_error(exc: Exception) -> str:
    message = str(exc).lower()

    if "invalid login credentials" in message or "invalid credentials" in message:
        return "Incorrect email or password."
    if "email not confirmed" in message:
        return "Please confirm your email address before signing in."
    if "user already registered" in message or "already been registered" in message:
        return "An account with this email already exists. Sign in instead."
    if "password should be at least" in message:
        return "Use a stronger password."
    if "invalid email" in message or "unable to validate email" in message:
        return "Enter a valid email address."
    if "rate limit" in message or "too many" in message:
        return "Too many attempts. Please wait a moment and try again."
    if "manual linking" in message:
        return (
            "Google account linking is not enabled for this project. "
            "Contact an administrator."
        )
    if (
        "identity already exists" in message
        or "already linked" in message
        or "identity_already_exists" in message
    ):
        return "That Google account is already linked to another account."
    if "database error" in message:
        return "The account could not be saved. Please try again."

    logger.warning("Unhandled Supabase auth error: %s", exc)
    return "Something went wrong. Please try again."


def _friendly_mfa_error(exc: Exception) -> str:
    message = str(exc).lower()

    if "invalid" in message or "expired" in message or "code" in message:
        return "That code is invalid or has expired. Please try again."
    if "not found" in message or "factor not found" in message:
        return "That authenticator could not be found. Refresh and try again."
    if "aal2" in message or "assurance" in message or "insufficient" in message:
        return "Verify your authenticator app before making this change."
    if "mfa" in message and ("disabled" in message or "not enabled" in message):
        return (
            "Two-factor authentication is not enabled for this project. "
            "Contact an administrator."
        )
    if "rate limit" in message or "too many" in message:
        return "Too many attempts. Please wait a moment and try again."

    logger.warning("Unhandled Supabase MFA error: %s", exc)
    return "The authenticator request could not be completed. Please try again."


def _verified_totp_factor(auth_user) -> str | None:
    """Return the id of the user's first verified TOTP factor, if any."""
    for factor in getattr(auth_user, "factors", None) or []:
        factor_type = str(getattr(factor, "factor_type", "") or "").lower()
        status = str(getattr(factor, "status", "") or "").lower()
        if factor_type == "totp" and status == "verified":
            factor_id = getattr(factor, "id", None)
            if factor_id:
                return str(factor_id)
    return None


def _qr_data_uri(qr_code: str) -> str:
    """Return a browser-safe data URI for the TOTP QR code.

    Supabase returns a raw SVG string and ``supabase-py`` prefixes it as a
    non-base64 data URI. SVG fill colors contain ``#``, which browsers treat as
    a URL fragment, truncating the image and producing an unscannable QR code.
    Base64 encoding preserves the full markup.
    """
    if not qr_code:
        return ""

    payload = qr_code
    if payload.startswith("data:"):
        header, _, data = payload.partition(",")
        if ";base64" in header:
            return payload
        payload = data

    encoded = base64.b64encode(payload.encode("utf-8")).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def _totp_qr_data_uri(uri: str, fallback: str = "") -> str:
    """Render a crisp PNG QR from the otpauth URI locally.

    Authenticator apps scan a raster QR with pixel-aligned modules and a proper
    quiet zone far more reliably than a provider-supplied SVG that the browser
    scales. Falls back to Supabase's QR when the URI is unavailable.
    """
    if not uri:
        return _qr_data_uri(fallback)

    try:
        qr = segno.make_qr(uri, error="m")
        buffer = io.BytesIO()
        qr.save(
            buffer,
            kind="png",
            scale=10,
            border=4,
            dark="black",
            light="white",
        )
    except Exception:
        logger.warning("Could not render TOTP QR locally", exc_info=True)
        return _qr_data_uri(fallback)

    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def _profile_payload(
    *,
    first_name: str,
    middle_name: str | None,
    last_name: str,
    contact: str,
    region: str,
    province: str,
    city: str,
    barangay: str,
    street_address: str,
) -> dict:
    def _clean(field: str, value: str | None) -> str:
        return sanitize_text(value, FIELD_LIMITS[field])

    return {
        "role": "analyst",
        "first_name": _clean("first_name", first_name),
        "middle_name": _clean("middle_name", middle_name) or None,
        "last_name": _clean("last_name", last_name),
        "contact": _clean("contact", contact),
        "region": _clean("region", region),
        "province": _clean("province", province),
        "city": _clean("city", city),
        "barangay": _clean("barangay", barangay),
        "street_address": _clean("street_address", street_address),
    }


def _profile_for(user_id, client) -> Profile | None:
    """Read a profile, returning ``None`` instead of raising."""
    try:
        return Profile.get(user_id, client=client)
    except Exception:
        return None


def _google_names(metadata: dict) -> tuple[str, str]:
    first_name = (
        metadata.get("given_name") or metadata.get("first_name") or ""
    ).strip()
    last_name = (
        metadata.get("family_name") or metadata.get("last_name") or ""
    ).strip()

    full_name = (
        metadata.get("full_name") or metadata.get("name") or ""
    ).strip()
    parts = full_name.split()

    if not first_name and parts:
        first_name = parts[0]
    if not last_name and len(parts) > 1:
        last_name = parts[-1]

    return first_name, last_name


def start_google_oauth(flask_session, *, redirect_to: str) -> str:
    """Build the Supabase Google authorization URL.

    The PKCE code verifier is written into the Flask session by the custom
    storage so the callback can complete the exchange.
    """
    client = _oauth_client(flask_session)

    try:
        response = client.auth.sign_in_with_oauth(
            {
                "provider": "google",
                "options": {
                    "redirect_to": redirect_to,
                    "query_params": {"prompt": "select_account"},
                },
            }
        )
    except Exception as exc:
        raise AccountError(_friendly_auth_error(exc)) from exc

    url = getattr(response, "url", None)
    if not url:
        raise AccountError("Google sign-in is not available right now.")

    return url


def complete_google_oauth(flask_session, *, auth_code: str) -> OAuthSignInResult:
    """Exchange the Google callback code and find or prepare the profile."""
    client = _oauth_client(flask_session)

    try:
        response = client.auth.exchange_code_for_session(
            {"auth_code": auth_code}
        )
    except Exception as exc:
        raise AccountError(_friendly_auth_error(exc)) from exc

    auth_user = getattr(response, "user", None)
    auth_session = getattr(response, "session", None)

    if (
        auth_user is None
        or not getattr(auth_user, "id", None)
        or auth_session is None
    ):
        raise AccountError(
            "Google sign-in could not be completed. Please try again."
        )

    email = getattr(auth_user, "email", None) or ""

    try:
        client.postgrest.auth(auth_session.access_token)
    except Exception:
        pass

    profile = _profile_for(auth_user.id, client)
    if profile is None:
        profile = _profile_for(auth_user.id, supabase)

    if profile is not None:
        if profile.is_archived:
            raise AccountError(_disabled_account_message())
        return OAuthSignInResult(
            profile=profile,
            email=email,
            access_token=auth_session.access_token,
            refresh_token=auth_session.refresh_token,
            mfa_factor_id=_verified_totp_factor(auth_user),
        )

    # Google sign-up does not supply the address/contact fields required by
    # the profiles table, so collect them before creating the profile.
    metadata = getattr(auth_user, "user_metadata", None) or {}
    first_name, last_name = _google_names(metadata)

    setup_token = secrets.token_urlsafe(32)
    pending = PendingOAuth(
        user_id=str(auth_user.id),
        email=email,
        first_name=first_name,
        last_name=last_name,
        access_token=auth_session.access_token,
        refresh_token=auth_session.refresh_token,
        expires_at=time.time() + _PENDING_TTL,
    )

    with _pending_lock:
        _prune_pending_locked()
        _pending_oauth[setup_token] = pending

    return OAuthSignInResult(
        profile=None,
        email=email,
        setup_token=setup_token,
        first_name=first_name,
        last_name=last_name,
        access_token=auth_session.access_token,
        refresh_token=auth_session.refresh_token,
    )


def google_account_status(flask_session) -> dict:
    """Describe the signed-in user's linked sign-in methods.

    Returns a template-friendly dictionary. Existing email/password accounts
    can link Google, and linked accounts can unlink it as long as another
    identity (such as email/password) remains.
    """
    status = {
        "linked": False,
        "can_link": False,
        "can_unlink": False,
        "providers": [],
        "google_email": None,
        "error": None,
    }

    client = supabase_for_session(flask_session)
    if client is None:
        status["error"] = (
            "Your session expired. Sign in again to manage sign-in methods."
        )
        return status

    try:
        response = client.auth.get_user()
    except Exception:
        logger.warning("Could not load linked identities", exc_info=True)
        status["error"] = "Your sign-in methods could not be loaded right now."
        return status

    auth_user = getattr(response, "user", None)
    identities = getattr(auth_user, "identities", None) or []

    providers: list[str] = []
    for identity in identities:
        provider = str(getattr(identity, "provider", "") or "").strip().lower()
        if provider and provider not in providers:
            providers.append(provider)
        if provider == "google" and status["google_email"] is None:
            data = getattr(identity, "identity_data", None) or {}
            if isinstance(data, dict):
                status["google_email"] = data.get("email")

    linked = "google" in providers
    has_password = "email" in providers
    status.update(
        {
            "linked": linked,
            "can_link": not linked,
            "can_unlink": linked and has_password,
            "providers": providers,
        }
    )
    return status


def start_google_link(flask_session, *, redirect_to: str) -> str:
    """Build the Google authorization URL used to link a new identity."""
    access_token = flask_session.get("access_token")
    refresh_token = flask_session.get("refresh_token")
    if not access_token or not refresh_token:
        raise AccountError(
            "Your session expired. Sign in again to connect Google."
        )

    client = _oauth_client(flask_session)
    try:
        auth_response = client.auth.set_session(access_token, refresh_token)
    except Exception as exc:
        logger.warning(
            "Could not restore session for Google linking", exc_info=True
        )
        raise AccountError(
            "Your session expired. Sign in again to connect Google."
        ) from exc

    refreshed = getattr(auth_response, "session", None)
    if refreshed is not None:
        flask_session["access_token"] = refreshed.access_token
        flask_session["refresh_token"] = refreshed.refresh_token

    try:
        response = client.auth.link_identity(
            {
                "provider": "google",
                "options": {
                    "redirect_to": redirect_to,
                    "query_params": {"prompt": "select_account"},
                },
            }
        )
    except Exception as exc:
        raise AccountError(_friendly_auth_error(exc)) from exc

    url = getattr(response, "url", None)
    if not url:
        raise AccountError("Google could not be connected right now.")

    return url


def complete_google_link(flask_session, *, auth_code: str) -> str:
    """Finish linking a Google identity and return the auth user id."""
    client = _oauth_client(flask_session)

    try:
        response = client.auth.exchange_code_for_session(
            {"auth_code": auth_code}
        )
    except Exception as exc:
        raise AccountError(_friendly_auth_error(exc)) from exc

    auth_user = getattr(response, "user", None)
    auth_session = getattr(response, "session", None)

    if auth_user is None or auth_session is None:
        raise AccountError("Google could not be connected. Please try again.")

    current_id = str((flask_session.get("user") or {}).get("id") or "")
    if current_id and str(auth_user.id) != current_id:
        raise AccountError(
            "That Google account belongs to a different DeceptiScan user."
        )

    providers = {
        str(getattr(identity, "provider", "") or "").lower()
        for identity in (getattr(auth_user, "identities", None) or [])
    }
    if "google" not in providers:
        raise AccountError("Google could not be connected. Please try again.")

    flask_session["access_token"] = auth_session.access_token
    flask_session["refresh_token"] = auth_session.refresh_token
    return str(auth_user.id)


def unlink_google(flask_session) -> None:
    """Unlink the Google identity from the signed-in user."""
    client = supabase_for_session(flask_session)
    if client is None:
        raise AccountError(
            "Your session expired. Sign in again to disconnect Google."
        )

    try:
        response = client.auth.get_user()
    except Exception as exc:
        logger.warning("Could not load identities for unlinking", exc_info=True)
        raise AccountError(
            "Your sign-in methods could not be loaded right now."
        ) from exc

    auth_user = getattr(response, "user", None)
    identities = getattr(auth_user, "identities", None) or []

    google_identity = next(
        (
            identity
            for identity in identities
            if str(getattr(identity, "provider", "") or "").lower() == "google"
        ),
        None,
    )
    if google_identity is None:
        raise AccountError("Google is not connected to this account.")

    if not any(
        str(getattr(identity, "provider", "") or "").lower() != "google"
        for identity in identities
    ):
        raise AccountError(
            "Set up another sign-in method before disconnecting Google."
        )

    try:
        client.auth.unlink_identity(google_identity)
    except Exception as exc:
        raise AccountError(_friendly_auth_error(exc)) from exc


def mfa_status(flask_session) -> dict:
    """Describe the signed-in user's authenticator-app enrollment."""
    status = {
        "enabled": False,
        "factors": [],
        "current_level": None,
        "next_level": None,
        "error": None,
    }

    client = supabase_for_session(flask_session)
    if client is None:
        status["error"] = (
            "Your session expired. Sign in again to manage two-factor "
            "authentication."
        )
        return status

    try:
        response = client.auth.get_user()
    except Exception:
        logger.warning("Could not load MFA factors", exc_info=True)
        status["error"] = "Two-factor settings could not be loaded right now."
        return status

    auth_user = getattr(response, "user", None)
    factors = []
    for factor in getattr(auth_user, "factors", None) or []:
        factor_type = str(getattr(factor, "factor_type", "") or "").lower()
        factor_status = str(getattr(factor, "status", "") or "").lower()
        if factor_type != "totp" or factor_status != "verified":
            continue

        created = getattr(factor, "created_at", None)
        if hasattr(created, "strftime"):
            created_label = created.strftime("%b %d, %Y")
        else:
            created_label = str(created or "")[:10]

        factors.append(
            {
                "id": str(getattr(factor, "id", "")),
                "friendly_name": getattr(factor, "friendly_name", None)
                or "Authenticator app",
                "created_at": created_label,
            }
        )

    status["factors"] = factors
    status["enabled"] = bool(factors)

    try:
        aal = client.auth.mfa.get_authenticator_assurance_level()
        status["current_level"] = aal.current_level
        status["next_level"] = aal.next_level
    except Exception:
        logger.debug("Could not read authenticator assurance level")

    return status


def begin_mfa_enrollment(
    flask_session, *, friendly_name: str = "Authenticator app"
) -> dict:
    """Create an unverified TOTP factor and return its setup details."""
    client = supabase_for_session(flask_session)
    if client is None:
        raise AccountError(
            "Your session expired. Sign in again to enable two-factor "
            "authentication."
        )

    # Clear abandoned enrollments so the user starts from a clean state.
    try:
        existing = client.auth.mfa.list_factors()
        for factor in existing.all:
            factor_type = str(getattr(factor, "factor_type", "") or "").lower()
            factor_status = str(getattr(factor, "status", "") or "").lower()
            if factor_type == "totp" and factor_status == "unverified":
                try:
                    client.auth.mfa.unenroll({"factor_id": factor.id})
                except Exception:
                    logger.debug("Could not remove stale MFA factor")
    except Exception:
        logger.debug("Could not inspect existing MFA factors")

    try:
        response = client.auth.mfa.enroll(
            {
                "factor_type": "totp",
                "friendly_name": friendly_name,
                "issuer": "DeceptiScan",
            }
        )
    except Exception as exc:
        raise AccountError(_friendly_mfa_error(exc)) from exc

    totp = getattr(response, "totp", None)
    if totp is None:
        raise AccountError(
            "The authenticator could not be created. Please try again."
        )

    return {
        "factor_id": str(response.id),
        "friendly_name": response.friendly_name or friendly_name,
        "qr_code": _totp_qr_data_uri(totp.uri, totp.qr_code),
        "secret": totp.secret,
        "uri": totp.uri,
    }


def verify_mfa_enrollment(
    flask_session, *, factor_id: str, code: str
) -> None:
    """Verify the first code for a newly enrolled authenticator."""
    client = supabase_for_session(flask_session)
    if client is None:
        raise AccountError(
            "Your session expired. Sign in again to enable two-factor "
            "authentication."
        )

    code = (code or "").strip()
    if not (len(code) == 6 and code.isdigit()):
        raise AccountError(
            "Enter the 6-digit code from your authenticator app."
        )

    try:
        result = client.auth.mfa.challenge_and_verify(
            {"factor_id": factor_id, "code": code}
        )
    except Exception as exc:
        raise AccountError(_friendly_mfa_error(exc)) from exc

    flask_session["access_token"] = result.access_token
    flask_session["refresh_token"] = result.refresh_token


def disable_mfa(flask_session, *, code: str = "") -> None:
    """Remove the user's authenticator, verifying with a code when needed."""
    client = supabase_for_session(flask_session)
    if client is None:
        raise AccountError(
            "Your session expired. Sign in again to disable two-factor "
            "authentication."
        )

    try:
        factors = client.auth.mfa.list_factors()
    except Exception as exc:
        raise AccountError(_friendly_mfa_error(exc)) from exc

    totp = factors.totp[0] if factors.totp else None
    if totp is None:
        raise AccountError(
            "Two-factor authentication is not enabled on this account."
        )

    try:
        aal = client.auth.mfa.get_authenticator_assurance_level()
        current_level = aal.current_level
    except Exception:
        current_level = None

    if current_level != "aal2":
        code = (code or "").strip()
        if not (len(code) == 6 and code.isdigit()):
            raise AccountError(
                "Enter your current 6-digit code to disable two-factor "
                "authentication."
            )
        try:
            result = client.auth.mfa.challenge_and_verify(
                {"factor_id": totp.id, "code": code}
            )
        except Exception as exc:
            raise AccountError(_friendly_mfa_error(exc)) from exc

        flask_session["access_token"] = result.access_token
        flask_session["refresh_token"] = result.refresh_token

    try:
        client.auth.mfa.unenroll({"factor_id": totp.id})
    except Exception as exc:
        raise AccountError(_friendly_mfa_error(exc)) from exc


def complete_mfa_login(flask_session, *, code: str) -> AuthResult:
    """Verify the authenticator code for a pending password/Google login."""
    pending = flask_session.get("mfa_pending") or {}
    access_token = pending.get("access_token")
    refresh_token = pending.get("refresh_token")
    factor_id = pending.get("factor_id")
    user_id = pending.get("user_id")
    email = pending.get("email") or ""

    if not access_token or not refresh_token or not factor_id or not user_id:
        raise AccountError(
            "Your verification session expired. Sign in again."
        )

    code = (code or "").strip()
    if not (len(code) == 6 and code.isdigit()):
        raise AccountError(
            "Enter the 6-digit code from your authenticator app."
        )

    client = _session_client()
    try:
        auth_response = client.auth.set_session(access_token, refresh_token)
    except Exception as exc:
        raise AccountError(
            "Your verification session expired. Sign in again."
        ) from exc

    refreshed = getattr(auth_response, "session", None)
    if refreshed is not None:
        pending["access_token"] = refreshed.access_token
        pending["refresh_token"] = refreshed.refresh_token
        flask_session["mfa_pending"] = pending

    try:
        result = client.auth.mfa.challenge_and_verify(
            {"factor_id": factor_id, "code": code}
        )
    except Exception as exc:
        raise AccountError(_friendly_mfa_error(exc)) from exc

    profile = _profile_for(user_id, client)
    if profile is None:
        profile = _profile_for(user_id, supabase)

    if profile is None:
        raise AccountError(
            "No profile is linked to this account. Contact an administrator."
        )

    if profile.is_archived:
        raise AccountError(_disabled_account_message())

    return AuthResult(
        profile=profile,
        email=email,
        access_token=result.access_token,
        refresh_token=result.refresh_token,
    )


def get_pending_oauth(token: str | None) -> PendingOAuth | None:
    """Return an unexpired pending Google sign-up, if it exists."""
    if not token:
        return None

    with _pending_lock:
        _prune_pending_locked()
        return _pending_oauth.get(token)


def complete_profile_setup(
    *,
    token: str | None,
    first_name: str,
    middle_name: str | None,
    last_name: str,
    contact: str,
    region: str,
    province: str,
    city: str,
    barangay: str,
    street_address: str,
) -> AuthResult:
    """Create the profile for a Google user who just completed the form."""
    pending = get_pending_oauth(token)
    if pending is None:
        raise AccountError(
            "Your Google sign-in expired. Please sign in with Google again."
        )

    client = _session_client()
    try:
        auth_response = client.auth.set_session(
            pending.access_token, pending.refresh_token
        )
    except Exception as exc:
        raise AccountError(
            "Your Google sign-in expired. Please sign in with Google again."
        ) from exc

    refreshed = getattr(auth_response, "session", None)
    if refreshed is not None:
        try:
            client.postgrest.auth(refreshed.access_token)
        except Exception:
            pass

    payload = _profile_payload(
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

    try:
        profile = Profile.create(
            id=pending.user_id, client=client, **payload
        )
    except Exception:
        # A retry may race with a previous successful write.
        profile = _profile_for(pending.user_id, client)

        if profile is None:
            try:
                profile = Profile.create(
                    id=pending.user_id, client=supabase, **payload
                )
            except Exception as exc:
                profile = _profile_for(pending.user_id, supabase)
                if profile is None:
                    logger.exception(
                        "Could not create Google profile for auth user %s",
                        pending.user_id,
                    )
                    raise AccountError(
                        "Your profile could not be saved. Please try again."
                    ) from exc

    if profile.is_archived:
        raise AccountError(_disabled_account_message())

    with _pending_lock:
        _pending_oauth.pop(token, None)

    access_token = pending.access_token
    refresh_token = pending.refresh_token
    if refreshed is not None:
        access_token = refreshed.access_token
        refresh_token = refreshed.refresh_token

    return AuthResult(
        profile=profile,
        email=pending.email,
        access_token=access_token,
        refresh_token=refresh_token,
    )


def register_account(
    *,
    email: str,
    password: str,
    first_name: str,
    middle_name: str | None,
    last_name: str,
    contact: str,
    region: str,
    province: str,
    city: str,
    barangay: str,
    street_address: str,
) -> RegistrationResult:
    """Create a Supabase Auth user and its profile.

    The plaintext password is only forwarded to Supabase Auth (GoTrue), which
    hashes it with bcrypt before storing it in ``auth.users``. DeceptiScan
    never persists or logs the password.

    Profile fields are sent as sign-up metadata so the
    ``on_auth_user_created`` trigger can create the profile even when email
    confirmation is required. A dedicated client is used so, when confirmation
    is disabled, the profile can also be created through the user's new JWT.
    """
    client = create_supabase_client()

    payload = _profile_payload(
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

    try:
        response = client.auth.sign_up(
            {
                "email": email,
                "password": password,
                "options": {
                    "data": {
                        key: value
                        for key, value in payload.items()
                        if key != "role"
                    }
                },
            }
        )
    except Exception as exc:
        raise AccountError(_friendly_auth_error(exc)) from exc

    auth_user = getattr(response, "user", None)
    if auth_user is None or not getattr(auth_user, "id", None):
        raise AccountError(
            "Registration could not be completed. Please try again."
        )

    identities = getattr(auth_user, "identities", None)
    if identities is not None and len(identities) == 0:
        raise AccountError(
            "An account with this email already exists. Sign in instead."
        )

    confirmation_required = getattr(response, "session", None) is None
    profile = None

    if confirmation_required:
        # The on_auth_user_created trigger owns profile creation here. Reading
        # it back needs the user session, which does not exist until the email
        # address is confirmed.
        profile = _profile_for(auth_user.id, supabase)

        if profile is None and SUPABASE_SERVICE_KEY:
            # Fallback for projects that have not applied the signup trigger.
            try:
                profile = Profile.create(
                    id=auth_user.id, client=supabase, **payload
                )
            except Exception:
                profile = _profile_for(auth_user.id, supabase)
                if profile is None:
                    logger.exception(
                        "Could not create profile for auth user %s",
                        auth_user.id,
                    )
    else:
        profile = _profile_for(auth_user.id, client)

        if profile is None:
            try:
                profile = Profile.create(
                    id=auth_user.id, client=client, **payload
                )
            except Exception:
                # The signup trigger may have won the race; re-read before
                # deciding that profile creation failed.
                profile = _profile_for(auth_user.id, client)

                if profile is None:
                    try:
                        profile = Profile.create(
                            id=auth_user.id, client=supabase, **payload
                        )
                    except Exception as exc:
                        profile = _profile_for(auth_user.id, supabase)

                        if profile is None:
                            logger.exception(
                                "Could not create profile for auth user %s",
                                auth_user.id,
                            )
                            try:
                                supabase.auth.admin.delete_user(auth_user.id)
                            except Exception:
                                logger.warning(
                                    "Could not clean up orphan auth user %s",
                                    auth_user.id,
                                )
                            raise AccountError(
                                "Your account was created but the profile could not be saved. "
                                "Please contact an administrator."
                            ) from exc

    return RegistrationResult(
        profile=profile,
        confirmation_required=confirmation_required,
    )


def authenticate_account(*, email: str, password: str) -> AuthResult:
    """Sign in with email/password and return the matching active profile.

    Password verification happens inside Supabase Auth against the stored
    bcrypt hash; this app never hashes or stores credentials itself.
    """
    client = create_supabase_client()

    try:
        response = client.auth.sign_in_with_password(
            {"email": email, "password": password}
        )
    except Exception as exc:
        raise AccountError(_friendly_auth_error(exc)) from exc

    auth_user = getattr(response, "user", None)
    if auth_user is None or not getattr(auth_user, "id", None):
        raise AccountError("Incorrect email or password.")

    profile = _profile_for(auth_user.id, client)
    if profile is None:
        profile = _profile_for(auth_user.id, supabase)

    if profile is None:
        raise AccountError(
            "No profile is linked to this account. Contact an administrator."
        )

    if profile.is_archived:
        raise AccountError(_disabled_account_message())

    auth_session = getattr(response, "session", None)

    return AuthResult(
        profile=profile,
        email=getattr(auth_user, "email", None) or email,
        access_token=getattr(auth_session, "access_token", None),
        refresh_token=getattr(auth_session, "refresh_token", None),
        mfa_factor_id=_verified_totp_factor(auth_user),
    )
