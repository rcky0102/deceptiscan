"""Security event logging and sign-in throttling backed by Supabase.

Sign-in failures are recorded through the ``security_*`` PostgreSQL functions
in ``supabase/migrations/20261114000003_create_security_logs.sql`` so the
anonymous login page never needs direct table access. Administrators read the
trail through the session-scoped client, where row level security only exposes
events to active admins.
"""

from __future__ import annotations

import json
import logging
import math
import re
from typing import Any

from supabase import Client, create_client

from app.config.supabase import SUPABASE_KEY, SUPABASE_URL, supabase

__all__ = [
    "COOLDOWN_SECONDS",
    "EVENT_TYPES",
    "LOCKOUT_THRESHOLD",
    "SEVERITIES",
    "SecurityStoreError",
    "check_login_cooldown",
    "mark_alerts_reviewed",
    "normalize_email",
    "record_failed_login",
    "record_login_success",
    "record_security_event",
    "security_event_page",
    "unread_alert_count",
]

logger = logging.getLogger(__name__)

TABLE = "security_logs"
LOCKOUT_THRESHOLD = 5
COOLDOWN_SECONDS = 30
EVENT_TYPES = (
    "login_failed",
    "login_success",
    "account_lockout",
    "account_disabled",
    "account_enabled",
    "security_review",
)
SEVERITIES = ("info", "warning", "critical")
_SEARCH_STRIP = re.compile(r"[%,()]")


class SecurityStoreError(RuntimeError):
    """Raised when security events cannot be read or written."""


def _client(client: Client | None) -> Client:
    return client or supabase


def _friendly_error(exc: Exception) -> str:
    text = str(exc)
    if "Could not find the table" in text or "PGRST205" in text:
        return (
            "Security logging is not set up. Apply the migration "
            "supabase/migrations/20261114000003_create_security_logs.sql."
        )
    if "Could not find the function" in text or "PGRST202" in text:
        return (
            "Security logging is not set up. Apply the migration "
            "supabase/migrations/20261114000003_create_security_logs.sql."
        )
    if "permission denied" in text.lower() or "42501" in text:
        return "You do not have permission to access security logs."
    if "JWT" in text or "401" in text:
        return "Your session expired. Sign in again to load security logs."
    return "Security logging is unavailable right now."


def _as_json(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return default
    return value


def normalize_email(email: str | None) -> str:
    return (email or "").strip().lower()


def _rpc(name: str, params: dict[str, Any], *, client: Client | None = None) -> dict:
    response = _client(client).rpc(name, params).execute()
    data = response.data
    if isinstance(data, list):
        data = data[0] if data else {}
    return data if isinstance(data, dict) else {}


def _row_to_event(row: dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    for key in ("id", "user_id", "actor_id", "acknowledged_by"):
        data[key] = str(data[key]) if data.get(key) else None
    data["metadata"] = _as_json(data.get("metadata"), {})
    data["event_type"] = (data.get("event_type") or "security").lower()
    data["severity"] = (data.get("severity") or "info").lower()
    data["actor_name"] = data.get("actor_name") or "System"
    data["is_acknowledged"] = bool(data.get("is_acknowledged"))
    return data


def check_login_cooldown(
    email: str, *, client: Client | None = None
) -> dict[str, Any]:
    """Return the cooldown state for an email address."""
    email = normalize_email(email)
    if not email:
        return {"locked": False, "retry_after": 0, "failed_count": 0}

    try:
        data = _rpc(
            "security_check_cooldown",
            {"p_email": email},
            client=client,
        )
    except Exception as exc:
        raise SecurityStoreError(_friendly_error(exc)) from exc

    return {
        "locked": bool(data.get("locked")),
        "retry_after": int(data.get("retry_after") or 0),
        "failed_count": int(data.get("failed_count") or 0),
    }


def record_failed_login(
    *,
    email: str,
    ip_address: str = "",
    user_agent: str = "",
    client: Client | None = None,
) -> dict[str, Any]:
    """Record a failed sign-in and start the cooldown at the threshold."""
    email = normalize_email(email)
    if not email:
        return {
            "locked": False,
            "just_locked": False,
            "retry_after": 0,
            "failed_count": 0,
        }

    try:
        data = _rpc(
            "security_record_login_failure",
            {
                "p_email": email,
                "p_ip": ip_address or "",
                "p_user_agent": user_agent or "",
            },
            client=client,
        )
    except Exception as exc:
        raise SecurityStoreError(_friendly_error(exc)) from exc

    return {
        "locked": bool(data.get("locked")),
        "just_locked": bool(data.get("just_locked")),
        "retry_after": int(data.get("retry_after") or 0),
        "failed_count": int(data.get("failed_count") or 0),
    }


def record_login_success(
    *,
    email: str,
    access_token: str | None,
    refresh_token: str | None,
    ip_address: str = "",
    user_agent: str = "",
) -> bool:
    """Clear the failed-attempt counter using the user's own JWT.

    Failures are logged so a Supabase hiccup never blocks a valid sign-in.
    """
    email = normalize_email(email)
    if not email or not access_token or not refresh_token:
        return False

    try:
        client = create_client(SUPABASE_URL, SUPABASE_KEY)
        response = client.auth.set_session(access_token, refresh_token)
        session = getattr(response, "session", None)
        active_token = getattr(session, "access_token", None) or access_token
        client.postgrest.auth(active_token)
        _rpc(
            "security_record_login_success",
            {
                "p_email": email,
                "p_ip": ip_address or "",
                "p_user_agent": user_agent or "",
            },
            client=client,
        )
    except Exception:
        logger.warning("Could not record the successful sign-in", exc_info=True)
        return False

    return True


def record_security_event(
    *,
    event_type: str,
    severity: str,
    description: str,
    email: str | None = None,
    user_id: str | None = None,
    metadata: dict[str, Any] | None = None,
    client: Client | None = None,
) -> None:
    """Record an administrator security action through the guarded RPC."""
    if not (description or "").strip():
        raise SecurityStoreError("A security event needs a description.")

    try:
        _rpc(
            "security_record_admin_event",
            {
                "p_event_type": event_type,
                "p_severity": severity if severity in SEVERITIES else "info",
                "p_email": normalize_email(email) or None,
                "p_user_id": str(user_id) if user_id else None,
                "p_description": description.strip(),
                "p_metadata": metadata or {},
            },
            client=client,
        )
    except Exception as exc:
        raise SecurityStoreError(_friendly_error(exc)) from exc


def mark_alerts_reviewed(*, client: Client | None = None) -> int:
    """Acknowledge every unreviewed security alert (admins only)."""
    try:
        data = _rpc("security_acknowledge_alerts", {}, client=client)
    except Exception as exc:
        raise SecurityStoreError(_friendly_error(exc)) from exc

    return int(data.get("reviewed") or 0)


def unread_alert_count(*, client: Client | None = None) -> int:
    """Return the number of unreviewed critical security alerts."""
    try:
        response = (
            _client(client)
            .table(TABLE)
            .select("id", count="exact")
            .eq("severity", "critical")
            .eq("is_acknowledged", False)
            .limit(1)
            .execute()
        )
    except Exception as exc:
        raise SecurityStoreError(_friendly_error(exc)) from exc

    return int(response.count or 0)


def _search_expression(search: str) -> str | None:
    safe = _SEARCH_STRIP.sub(" ", search[:100]).strip()
    if not safe:
        return None
    pattern = f"%{safe}%"
    return (
        f"email.ilike.{pattern},"
        f"description.ilike.{pattern},"
        f"event_type.ilike.{pattern},"
        f"actor_name.ilike.{pattern},"
        f"ip_address.ilike.{pattern}"
    )


def _event_query(
    client: Client | None,
    event_type: str | None,
    severity: str | None,
    search: str | None,
    account_ids: list[str] | None = None,
):
    query = _client(client).table(TABLE).select("*", count="exact")

    if event_type in EVENT_TYPES:
        query = query.eq("event_type", event_type)
    if severity in SEVERITIES:
        query = query.eq("severity", severity)
    if account_ids is not None:
        query = query.in_("user_id", account_ids)

    if search:
        expression = _search_expression(search)
        if expression:
            query = query.or_(expression)

    return query.order("created_at", desc=True)


def security_event_page(
    *,
    page: int = 1,
    per_page: int = 25,
    event_type: str | None = None,
    severity: str | None = None,
    search: str | None = None,
    account_ids: list[str] | None = None,
    client: Client | None = None,
) -> dict[str, Any]:
    """Return one page of security events plus pagination metadata."""
    try:
        page = max(1, int(page))
        per_page = max(1, min(int(per_page), 100))

        if account_ids is not None and not account_ids:
            return {
                "items": [],
                "total": 0,
                "page": 1,
                "per_page": per_page,
                "pages": 1,
            }

        start = (page - 1) * per_page

        response = _event_query(
            client, event_type, severity, search, account_ids
        ).range(start, start + per_page - 1).execute()
        total = response.count
        if total is None:
            total = len(response.data or [])
        total = int(total)
        pages = max(1, math.ceil(total / per_page)) if total else 1

        if page > pages:
            page = pages
            start = (page - 1) * per_page
            response = _event_query(
                client, event_type, severity, search, account_ids
            ).range(start, start + per_page - 1).execute()
            if response.count is not None:
                total = int(response.count)
    except Exception as exc:
        raise SecurityStoreError(_friendly_error(exc)) from exc

    return {
        "items": [_row_to_event(row) for row in (response.data or [])],
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": pages,
    }
