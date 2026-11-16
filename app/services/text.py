"""Small text-hygiene helpers shared by validation and persistence."""

from __future__ import annotations

import re

__all__ = [
    "FIELD_LIMITS",
    "clean_text",
    "sanitize_text",
]

# Control characters that should never reach storage or an HTML response.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_WHITESPACE = re.compile(r"\s+")

FIELD_LIMITS: dict[str, int] = {
    "first_name": 80,
    "middle_name": 80,
    "last_name": 80,
    "contact": 120,
    "region": 120,
    "province": 120,
    "city": 120,
    "barangay": 120,
    "street_address": 200,
}


def clean_text(value: str | None) -> str:
    """Strip control characters and collapse surrounding whitespace."""
    text = _CONTROL_CHARS.sub(" ", str(value or ""))
    return _WHITESPACE.sub(" ", text).strip()


def sanitize_text(value: str | None, max_length: int) -> str:
    """Return cleaned text capped at ``max_length`` characters."""
    return clean_text(value)[:max_length]
