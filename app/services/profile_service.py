"""Shared profile validation and session representation helpers."""

from __future__ import annotations

import re


EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _valid_contact(contact: str) -> bool:
    contact = (contact or "").strip()
    if EMAIL_PATTERN.match(contact):
        return True
    digits = re.sub(r"\D", "", contact)
    return 7 <= len(digits) <= 15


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
) -> str | None:
    """Return a user-facing error message, or ``None`` when valid."""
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
