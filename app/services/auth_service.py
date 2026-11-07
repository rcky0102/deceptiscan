"""Account registration and sign-in backed by Supabase Auth."""

from __future__ import annotations

import logging
from dataclasses import dataclass

from app.config.supabase import (
    SUPABASE_SERVICE_KEY,
    create_supabase_client,
    supabase,
)
from app.models import Profile

__all__ = [
    "AccountError",
    "AuthResult",
    "RegistrationResult",
    "authenticate_account",
    "register_account",
]

logger = logging.getLogger(__name__)


class AccountError(Exception):
    """A user-facing account error."""


@dataclass(frozen=True)
class AuthResult:
    profile: Profile
    email: str


@dataclass(frozen=True)
class RegistrationResult:
    profile: Profile | None
    confirmation_required: bool = False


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
    if "database error" in message:
        return "The account could not be saved. Please try again."

    logger.warning("Unhandled Supabase auth error: %s", exc)
    return "Something went wrong. Please try again."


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
    return {
        "role": "analyst",
        "first_name": first_name,
        "middle_name": middle_name,
        "last_name": last_name,
        "contact": contact,
        "region": region,
        "province": province,
        "city": city,
        "barangay": barangay,
        "street_address": street_address,
    }


def _profile_for(user_id, client) -> Profile | None:
    """Read a profile, returning ``None`` instead of raising."""
    try:
        return Profile.get(user_id, client=client)
    except Exception:
        return None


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
    """Sign in with email/password and return the matching active profile."""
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
        raise AccountError(
            "This account has been archived. Contact an administrator."
        )

    return AuthResult(
        profile=profile,
        email=getattr(auth_user, "email", None) or email,
    )
