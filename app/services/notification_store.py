"""Dashboard notification feed.

Notifications are derived from data the app already records so no additional
migration is required:

* High-risk scan results (``assessments.level = 'high'``) notify the analyst who
  ran the scan and, for administrators, every user's scans.
* Account lockouts (``security_logs.event_type = 'account_lockout'``) notify
  administrators once a user reaches the five failed sign-in threshold.

Callers pass a client authenticated with the current session so row level
security scopes the feed to what the user is allowed to see.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from supabase import Client

from app.config.supabase import supabase
from app.services.assessment_store import AssessmentStoreError, list_assessments

__all__ = ["FEED_LIMIT", "WINDOW_DAYS", "build_notifications"]

logger = logging.getLogger(__name__)

SECURITY_TABLE = "security_logs"
FEED_LIMIT = 8
WINDOW_DAYS = 7
FETCH_LIMIT = 50


def _client(client: Client | None) -> Client:
    return client or supabase


def _parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _relative_label(created: datetime | None) -> str:
    if created is None:
        return ""
    seconds = (datetime.now(timezone.utc) - created).total_seconds()
    if seconds <= 0:
        return "Just now"
    minutes = int(seconds // 60)
    if minutes < 1:
        return "Just now"
    if minutes < 60:
        return f"{minutes}m ago"
    hours = minutes // 60
    if hours < 24:
        return f"{hours}h ago"
    days = hours // 24
    if days < 7:
        return f"{days}d ago"
    return created.strftime("%b %d")


def _high_scan_notifications(user, client, cutoff: datetime) -> list[dict[str, Any]]:
    include_all = user.get("role") == "admin"
    rows = list_assessments(
        None if include_all else user.get("id"),
        include_all=include_all,
        level="high",
        limit=FETCH_LIMIT,
        client=client,
    )

    items = []
    for row in rows:
        created = _parse_time(row.get("created_at"))
        if created is None or created < cutoff:
            continue

        host = (row.get("url") or {}).get("host") or row.get("input") or "The target"
        score = row.get("score")
        if score is None:
            message = f"{host} was flagged as a high-risk scan."
        else:
            message = f"{host} scored {int(score)}/100 on a high-risk scan."

        items.append(
            {
                "kind": "high_scan",
                "severity": "high",
                "id": f"scan:{row.get('assessment_id')}",
                "title": "High-risk scan detected",
                "message": message,
                "detail": "Open the assessment to review the signals.",
                "time_label": _relative_label(created),
                "assessment_id": row.get("assessment_id"),
                "sort_key": created,
            }
        )
    return items


def _lockout_notifications(client, cutoff: datetime) -> list[dict[str, Any]]:
    try:
        response = (
            _client(client)
            .table(SECURITY_TABLE)
            .select("id,email,description,created_at")
            .eq("event_type", "account_lockout")
            .order("created_at", desc=True)
            .limit(FETCH_LIMIT)
            .execute()
        )
    except Exception as exc:
        logger.warning("Could not load lockout notifications: %s", exc)
        return []

    items = []
    for row in response.data or []:
        created = _parse_time(row.get("created_at"))
        if created is None or created < cutoff:
            continue

        email = row.get("email") or "A user"
        items.append(
            {
                "kind": "lockout",
                "severity": "critical",
                "id": f"lockout:{row.get('id')}",
                "title": "Account lockout",
                "message": f"{email} failed to sign in 5 times.",
                "detail": "Review the security log and consider disabling the account.",
                "time_label": _relative_label(created),
                "sort_key": created,
            }
        )
    return items


def build_notifications(
    user,
    *,
    client: Client | None = None,
    limit: int = FEED_LIMIT,
    days: int = WINDOW_DAYS,
) -> dict[str, Any]:
    """Return recent notifications for the signed-in user.

    The result is ``{"items": [...], "count": total}`` where ``count`` is the
    number of notifications in the window and ``items`` is the newest page.
    """
    result: dict[str, Any] = {"items": [], "count": 0}
    if not user or not user.get("id"):
        return result

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    items: list[dict[str, Any]] = []

    try:
        items.extend(_high_scan_notifications(user, client, cutoff))
    except AssessmentStoreError as exc:
        logger.warning("Could not load scan notifications: %s", exc)

    if user.get("role") == "admin":
        items.extend(_lockout_notifications(client, cutoff))

    items.sort(key=lambda item: item["sort_key"], reverse=True)

    result["count"] = len(items)
    result["items"] = items[: max(1, int(limit))]
    for item in result["items"]:
        item.pop("sort_key", None)
    return result
