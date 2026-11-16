"""Shared profile validation and session representation helpers."""

from __future__ import annotations

import re

from app.services.text import FIELD_LIMITS, clean_text

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
EMAIL_MAX_LENGTH = 254
PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_LENGTH = 128


def _valid_contact(contact: str) -> bool:
    contact = (contact or "").strip()
    if EMAIL_PATTERN.match(contact):
        return True
    digits = re.sub(r"\D", "", contact)
    return 7 <= len(digits) <= 15


def _too_long(field: str) -> str:
    return (
        f"That {field.replace('_', ' ')} is too long "
        f"(max {FIELD_LIMITS[field]} characters)."
    )


def validate_profile_fields(
    *,
    first_name: str,
    last_name: str,
    contact: str,
    region: str,
    province: str,
    city: str,
    barangay: str,
    street_address: str,
    middle_name: str | None = None,
) -> str | None:
    """Return a user-facing error message, or ``None`` when valid."""
    first_name = clean_text(first_name)
    middle_name = clean_text(middle_name)
    last_name = clean_text(last_name)
    contact = clean_text(contact)
    region = clean_text(region)
    province = clean_text(province)
    city = clean_text(city)
    barangay = clean_text(barangay)
    street_address = clean_text(street_address)

    if len(first_name) < 2:
        return "Enter your first name."
    if len(last_name) < 2:
        return "Enter your last name."
    if not _valid_contact(contact):
        return "Enter a valid contact number or email address."
    if not region or not province or not city or not barangay:
        return "Select your complete address."
    if not street_address:
        return "Enter your street address."

    values = {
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
    for field_name, value in values.items():
        if len(value) > FIELD_LIMITS[field_name]:
            return _too_long(field_name)

    return None


def validate_password(password: str) -> str | None:
    """Return an error message when a password is unacceptable."""
    password = password or ""
    if len(password) < PASSWORD_MIN_LENGTH:
        return f"Use at least {PASSWORD_MIN_LENGTH} characters for your password."
    if len(password) > PASSWORD_MAX_LENGTH:
        return (
            f"Use no more than {PASSWORD_MAX_LENGTH} characters "
            "for your password."
        )
    if "\x00" in password:
        return "Choose a different password."
    return None


def initials(profile) -> str:
    first = (profile.first_name or "").strip()[:1]
    last = (profile.last_name or "").strip()[:1]
    return (first + last).upper() or "DS"


def session_user(profile, email: str) -> dict:
    """Build the user payload stored in the Flask session."""
    return {
        "id": profile.id,
        "name": profile.full_name or email,
        "email": email,
        "initials": initials(profile),
        "avatar_url": getattr(profile, "avatar_url", None),
        "role": profile.role,
        "role_label": "Administrator" if profile.role == "admin" else "Analyst",
    }
