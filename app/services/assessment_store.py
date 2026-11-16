"""Supabase-backed persistence for scan assessments.

Each scan is stored in ``public.assessments`` (see
``supabase/migrations/20261107070004_create_assessments.sql``). Callers should
pass a client authenticated with the current user's session so row level
security scopes reads and writes correctly:

    client = supabase_for_session(session)
    save_assessment(user["id"], result, client=client)

Admins (``is_admin()``) can read and aggregate every user's assessments.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from supabase import Client

from app.config.supabase import supabase

__all__ = [
    "AssessmentStoreError",
    "empty_stats",
    "save_assessment",
    "list_assessments",
    "get_assessment",
    "delete_assessment",
    "assessment_stats",
    "assessment_counts_by_user",
]

TABLE = "assessments"
_COLUMNS = "*"
_JSON_FIELDS = ("signals", "checks", "dns", "http", "virustotal")
_SEARCH_STRIP = re.compile(r"[%,()]")


class AssessmentStoreError(RuntimeError):
    """Raised when assessment data cannot be read or written."""


def _client(client: Client | None) -> Client:
    return client or supabase


def _friendly_error(exc: Exception) -> str:
    text = str(exc)
    if "Could not find the table" in text or "PGRST205" in text:
        return (
            "Assessment storage is not set up. Apply the migration "
            "supabase/migrations/20261107070004_create_assessments.sql."
        )
    if "permission denied" in text.lower() or "42501" in text:
        return "You do not have permission to access assessment storage."
    if "JWT" in text or "401" in text:
        return "Your session expired. Sign in again to load assessments."
    return "Assessment storage is unavailable right now."


def _as_json(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, str):
        try:
            import json

            return json.loads(value)
        except (TypeError, ValueError):
            return default
    return value


def _row_to_assessment(row: dict[str, Any]) -> dict[str, Any]:
    data = dict(row)

    data["signals"] = _as_json(data.get("signals"), [])
    data["checks"] = _as_json(data.get("checks"), [])
    data["dns"] = _as_json(data.get("dns"), {})
    data["http"] = _as_json(data.get("http"), {})
    data["virustotal"] = _as_json(data.get("virustotal"), {})

    raw_url = data.get("url") or ""
    host = data.get("host") or ""
    data["input"] = raw_url
    data["url"] = {
        "normalized": data.get("normalized_url") or raw_url,
        "host": host,
        "registered_domain": data.get("registered_domain") or "",
        "is_ip": bool(host) and ":" not in host and not re.search(r"[a-zA-Z]", host),
    }
    data["assessment_id"] = str(data["id"]) if data.get("id") else None
    return data


def save_assessment(
    user_id: str, result: dict[str, Any], *, client: Client | None = None
) -> str:
    """Persist a scan result and return its id."""
    assessment_id = str(uuid.uuid4())
    url_info = result.get("url") or {}

    payload = {
        "id": assessment_id,
        "user_id": str(user_id),
        "url": result.get("input") or url_info.get("normalized") or "",
        "normalized_url": url_info.get("normalized") or "",
        "registered_domain": url_info.get("registered_domain") or "",
        "host": url_info.get("host") or "",
        "score": int(result.get("score") or 0),
        "level": result.get("level") or "low",
        "risk_count": int(result.get("risk_count") or 0),
        "signals": result.get("signals") or [],
        "checks": result.get("checks") or [],
        "dns": result.get("dns") or {},
        "http": result.get("http") or {},
        "virustotal": result.get("virustotal") or {},
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    try:
        _client(client).table(TABLE).insert(payload).execute()
    except Exception as exc:
        raise AssessmentStoreError(_friendly_error(exc)) from exc

    return assessment_id


def _search_expression(search: str) -> str | None:
    safe = _SEARCH_STRIP.sub(" ", search[:100]).strip()
    if not safe:
        return None
    pattern = f"%{safe}%"
    return (
        f"url.ilike.{pattern},"
        f"normalized_url.ilike.{pattern},"
        f"registered_domain.ilike.{pattern}"
    )


def list_assessments(
    user_id: str | None,
    *,
    include_all: bool = False,
    level: str | None = None,
    search: str | None = None,
    limit: int = 100,
    client: Client | None = None,
) -> list[dict[str, Any]]:
    try:
        query = _client(client).table(TABLE).select(_COLUMNS)

        if not include_all:
            query = query.eq("user_id", str(user_id))

        if level in ("high", "medium", "low"):
            query = query.eq("level", level)

        if search:
            expression = _search_expression(search)
            if expression:
                query = query.or_(expression)

        query = query.order("created_at", desc=True).limit(
            max(1, min(int(limit), 500))
        )
        response = query.execute()
    except Exception as exc:
        raise AssessmentStoreError(_friendly_error(exc)) from exc

    return [_row_to_assessment(row) for row in (response.data or [])]


def get_assessment(
    assessment_id: str,
    user_id: str | None,
    *,
    include_all: bool = False,
    client: Client | None = None,
) -> dict[str, Any] | None:
    try:
        query = (
            _client(client).table(TABLE).select(_COLUMNS).eq("id", str(assessment_id))
        )
        if not include_all:
            query = query.eq("user_id", str(user_id))
        response = query.limit(1).execute()
    except Exception as exc:
        raise AssessmentStoreError(_friendly_error(exc)) from exc

    rows = response.data or []
    return _row_to_assessment(rows[0]) if rows else None


def delete_assessment(
    assessment_id: str,
    user_id: str | None,
    *,
    include_all: bool = False,
    client: Client | None = None,
) -> bool:
    try:
        query = _client(client).table(TABLE).delete().eq("id", str(assessment_id))
        if not include_all:
            query = query.eq("user_id", str(user_id))
        response = query.execute()
    except Exception as exc:
        raise AssessmentStoreError(_friendly_error(exc)) from exc

    return bool(response.data)


def assessment_counts_by_user(
    *, client: Client | None = None, limit: int = 5000
) -> dict[str, dict[str, Any]]:
    """Return per-user assessment counts and latest activity.

    The caller should pass an admin's session client; row level security then
    scopes the aggregate to every user for an admin. Keyed by ``user_id``.
    """
    try:
        response = (
            _client(client)
            .table(TABLE)
            .select("user_id,created_at")
            .order("created_at", desc=True)
            .limit(max(1, min(int(limit), 10000)))
            .execute()
        )
    except Exception as exc:
        raise AssessmentStoreError(_friendly_error(exc)) from exc

    counts: dict[str, dict[str, Any]] = {}
    for row in response.data or []:
        user_id = row.get("user_id")
        if not user_id:
            continue
        key = str(user_id)
        entry = counts.setdefault(key, {"count": 0, "last": None})
        entry["count"] += 1
        if entry["last"] is None:
            entry["last"] = row.get("created_at")
    return counts


def empty_stats() -> dict[str, Any]:
    return {
        "total": 0,
        "counts": {"high": 0, "medium": 0, "low": 0},
        "percentages": {"high": 0, "medium": 0, "low": 0},
        "average_score": 0,
        "top_signals": [],
        "last7": [],
        "virus_total_flagged": 0,
        "unique_domains": 0,
        "recent": [],
    }


def assessment_stats(
    user_id: str | None,
    *,
    include_all: bool = False,
    days: int = 7,
    client: Client | None = None,
) -> dict[str, Any]:
    """Aggregate assessment data for the overview and insights pages."""
    rows = list_assessments(
        user_id,
        include_all=include_all,
        limit=500,
        client=client,
    )

    if not rows:
        return empty_stats()

    total = len(rows)
    counts = {"high": 0, "medium": 0, "low": 0}
    signal_counts: dict[str, int] = {}
    scores: list[int] = []
    domains: set[str] = set()
    vt_flagged = 0

    for row in rows:
        level = row.get("level") if row.get("level") in counts else "low"
        counts[level] += 1
        scores.append(int(row.get("score") or 0))

        if row.get("registered_domain"):
            domains.add(row["registered_domain"])

        for signal in row.get("signals") or []:
            title = signal.get("title") or "Unknown signal"
            signal_counts[title] = signal_counts.get(title, 0) + 1

        vt = row.get("virustotal") or {}
        if vt.get("available") and (vt.get("malicious") or 0) > 0:
            vt_flagged += 1

    percentages = {
        level: round((count / total) * 100) if total else 0
        for level, count in counts.items()
    }
    top_signals = [
        {
            "title": title,
            "count": count,
            "percent": round((count / total) * 100) if total else 0,
        }
        for title, count in sorted(
            signal_counts.items(), key=lambda item: item[1], reverse=True
        )
    ][:8]

    today = datetime.now(timezone.utc).date()
    buckets = {
        (today - timedelta(days=offset)).isoformat(): 0
        for offset in range(days - 1, -1, -1)
    }
    for row in rows:
        created = (row.get("created_at") or "")[:10]
        if created in buckets:
            buckets[created] += 1

    last7 = []
    for date_str, count in buckets.items():
        label = datetime.fromisoformat(date_str).strftime("%a")
        last7.append({"date": date_str, "label": label, "count": count})
    peak = max((bucket["count"] for bucket in last7), default=0)
    for bucket in last7:
        bucket["percent"] = round((bucket["count"] / peak) * 100) if peak else 0

    return {
        "total": total,
        "counts": counts,
        "percentages": percentages,
        "average_score": round(sum(scores) / total) if total else 0,
        "top_signals": top_signals,
        "last7": last7,
        "virus_total_flagged": vt_flagged,
        "unique_domains": len(domains),
        "recent": rows[:6],
    }
