"""Supabase-backed audit logging for administrative and workspace activity.

Events are stored in ``public.audit_logs`` (see
``supabase/migrations/20261114000002_create_audit_logs.sql``). Writes should
use the signed-in user's session client so row level security records the real
actor; reads are restricted to active administrators.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

from supabase import Client

from app.config.supabase import supabase

__all__ = [
    "AuditStoreError",
    "CATEGORIES",
    "event_page",
    "list_events",
    "record_event",
]

TABLE = "audit_logs"
CATEGORIES = ("role", "account", "assessment", "export", "system")
_SEARCH_STRIP = re.compile(r"[%,()]")


class AuditStoreError(RuntimeError):
    """Raised when audit events cannot be read or written."""


def _client(client: Client | None) -> Client:
    return client or supabase


def _friendly_error(exc: Exception) -> str:
    text = str(exc)
    if "Could not find the table" in text or "PGRST205" in text:
        return (
            "Audit logging is not set up. Apply the migration "
            "supabase/migrations/20261114000002_create_audit_logs.sql."
        )
    if "permission denied" in text.lower() or "42501" in text:
        return "You do not have permission to access audit logs."
    if "JWT" in text or "401" in text:
        return "Your session expired. Sign in again to load audit logs."
    return "Audit logging is unavailable right now."


def _as_json(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return default
    return value


def _row_to_event(row: dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    data["id"] = str(data["id"]) if data.get("id") else None
    data["actor_id"] = str(data["actor_id"]) if data.get("actor_id") else None
    data["target_id"] = str(data["target_id"]) if data.get("target_id") else None
    data["metadata"] = _as_json(data.get("metadata"), {})
    data["category"] = (data.get("category") or "system").lower()
    data["actor_name"] = data.get("actor_name") or "System"
    return data


def record_event(
    *,
    actor_id: str | None,
    actor_name: str,
    action: str,
    category: str,
    description: str,
    target_id: str | None = None,
    target_name: str | None = None,
    metadata: dict[str, Any] | None = None,
    client: Client | None = None,
) -> str | None:
    """Insert an audit event and return its id."""
    if category not in CATEGORIES:
        raise AuditStoreError(f"Unknown audit category: {category}.")
    if not (action or "").strip() or not (description or "").strip():
        raise AuditStoreError("An audit event needs an action and description.")

    payload = {
        "actor_id": str(actor_id) if actor_id else None,
        "actor_name": (actor_name or "System").strip(),
        "action": action.strip(),
        "category": category,
        "description": description.strip(),
        "target_id": str(target_id) if target_id else None,
        "target_name": (target_name or "").strip() or None,
        "metadata": metadata or {},
    }

    try:
        response = _client(client).table(TABLE).insert(payload).execute()
    except Exception as exc:
        raise AuditStoreError(_friendly_error(exc)) from exc

    rows = response.data or []
    return str(rows[0]["id"]) if rows and rows[0].get("id") else None


def _search_expression(search: str) -> str | None:
    safe = _SEARCH_STRIP.sub(" ", search[:100]).strip()
    if not safe:
        return None
    pattern = f"%{safe}%"
    return (
        f"actor_name.ilike.{pattern},"
        f"description.ilike.{pattern},"
        f"action.ilike.{pattern},"
        f"target_name.ilike.{pattern}"
    )


def _event_query(
    client: Client | None,
    category: str | None,
    search: str | None,
):
    query = _client(client).table(TABLE).select("*", count="exact")

    if category in CATEGORIES:
        query = query.eq("category", category)

    if search:
        expression = _search_expression(search)
        if expression:
            query = query.or_(expression)

    return query.order("created_at", desc=True)


def list_events(
    *,
    limit: int = 25,
    category: str | None = None,
    search: str | None = None,
    client: Client | None = None,
) -> list[dict[str, Any]]:
    """Return recent audit events, newest first."""
    try:
        query = _event_query(client, category, search)
        response = query.limit(max(1, min(int(limit), 200))).execute()
    except Exception as exc:
        raise AuditStoreError(_friendly_error(exc)) from exc

    return [_row_to_event(row) for row in (response.data or [])]


def event_page(
    *,
    page: int = 1,
    per_page: int = 25,
    category: str | None = None,
    search: str | None = None,
    client: Client | None = None,
) -> dict[str, Any]:
    """Return one page of audit events plus pagination metadata."""
    try:
        page = max(1, int(page))
        per_page = max(1, min(int(per_page), 100))
        start = (page - 1) * per_page

        response = _event_query(client, category, search).range(
            start, start + per_page - 1
        ).execute()
        total = response.count
        if total is None:
            total = len(response.data or [])
        total = int(total)
        pages = max(1, math.ceil(total / per_page)) if total else 1

        if page > pages:
            page = pages
            start = (page - 1) * per_page
            response = _event_query(client, category, search).range(
                start, start + per_page - 1
            ).execute()
            if response.count is not None:
                total = int(response.count)
    except Exception as exc:
        raise AuditStoreError(_friendly_error(exc)) from exc

    return {
        "items": [_row_to_event(row) for row in (response.data or [])],
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": pages,
    }
