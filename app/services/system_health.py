"""Live system health checks for the admin console.

The checks are intentionally lightweight: a small number of count queries
against Supabase, an offline heuristic-engine self-test, and a DNS probe. They
are cached briefly so dashboard panels and the dedicated health page do not
re-run every check on each request.
"""

from __future__ import annotations

import os
import platform
import threading
import time
from datetime import datetime, timezone
from importlib import metadata
from typing import Any

import dns.exception
import dns.resolver
from supabase import Client

from app.config.supabase import supabase
from app.services.scan_service import health_check as scan_engine_health

__all__ = ["CACHE_TTL", "collect_health"]

CACHE_TTL = 20
_PROCESS_STARTED = time.time()
_DNS_HOST = "example.com"

_STATUS_LABELS = {
    "operational": "Operational",
    "degraded": "Degraded",
    "outage": "Unavailable",
}

_cache_lock = threading.Lock()
_cache: dict[str, Any] = {"data": None, "expires": 0.0}


def _client(client: Client | None) -> Client:
    return client or supabase


def _elapsed_ms(started: float) -> int:
    return round((time.perf_counter() - started) * 1000)


def _format_duration(seconds: float) -> str:
    total = max(0, int(seconds))
    days, remainder = divmod(total, 86_400)
    hours, remainder = divmod(remainder, 3_600)
    minutes, secs = divmod(remainder, 60)

    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def _package_version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "unknown"


def _storage_error(exc: Exception, table: str) -> str:
    text = str(exc)
    if "Could not find the table" in text or "PGRST205" in text:
        migrations = {
            "profiles": "Apply the profiles migration.",
            "assessments": (
                "Apply supabase/migrations/"
                "20261107070004_create_assessments.sql."
            ),
            "audit_logs": (
                "Apply supabase/migrations/"
                "20261114000002_create_audit_logs.sql."
            ),
        }
        return migrations.get(table, "The table is not available.")
    if "permission denied" in text.lower() or "42501" in text:
        return "Permission denied by row level security."
    if "JWT" in text or "401" in text:
        return "The Supabase session could not be restored."
    return "The database query failed."


def _count(
    client: Client | None,
    table: str,
    *,
    since: str | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        query = _client(client).table(table).select("id", count="exact")
        if since:
            query = query.gte("created_at", since)
        response = query.limit(1).execute()
        count = response.count
        if count is None:
            count = len(response.data or [])
        return {
            "count": int(count),
            "latency_ms": _elapsed_ms(started),
            "error": None,
        }
    except Exception as exc:
        return {
            "count": 0,
            "latency_ms": _elapsed_ms(started),
            "error": _storage_error(exc, table),
        }


def _dns_probe() -> dict[str, Any]:
    started = time.perf_counter()
    try:
        answers = dns.resolver.resolve(_DNS_HOST, "A", lifetime=3)
        addresses = [answer.address for answer in answers]
        if not addresses:
            raise dns.exception.DNSException("No address records returned.")
        return {
            "ok": True,
            "latency_ms": _elapsed_ms(started),
            "detail": f"{_DNS_HOST} resolved to {len(addresses)} address(es).",
        }
    except Exception:
        return {
            "ok": False,
            "latency_ms": _elapsed_ms(started),
            "detail": "Outbound DNS resolution failed.",
        }


def _component(
    key: str,
    name: str,
    status: str,
    detail: str,
    *,
    latency_ms: int | None = None,
    value: str | None = None,
) -> dict[str, Any]:
    return {
        "key": key,
        "name": name,
        "status": status,
        "status_label": _STATUS_LABELS.get(status, "Unknown"),
        "detail": detail,
        "latency_ms": latency_ms,
        "value": value or _STATUS_LABELS.get(status, "Unknown"),
    }


def _collect(client: Client | None) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)

    profiles = _count(client, "profiles")
    assessments = _count(client, "assessments")
    assessments_today = _count(
        client, "assessments", since=midnight.isoformat()
    )
    audits = _count(client, "audit_logs")

    database_status = "operational" if not profiles["error"] else "outage"
    assessments_status = "operational" if not assessments["error"] else "degraded"
    audit_status = "operational" if not audits["error"] else "degraded"

    engine = scan_engine_health()
    engine_status = "operational" if engine.get("ok") else "degraded"

    dns = _dns_probe()
    dns_status = "operational" if dns["ok"] else "degraded"

    components = [
        _component(
            "api",
            "Application API",
            "operational",
            "The admin console is responding.",
            value="Online",
        ),
        _component(
            "database",
            "Database",
            database_status,
            profiles["error"] or "Profiles table reachable.",
            latency_ms=profiles["latency_ms"],
            value=f"{profiles['latency_ms']} ms",
        ),
        _component(
            "engine",
            "Heuristic engine",
            engine_status,
            engine["detail"],
            latency_ms=engine.get("latency_ms"),
        ),
        _component(
            "dns",
            "DNS resolver",
            dns_status,
            dns["detail"],
            latency_ms=dns.get("latency_ms"),
        ),
        _component(
            "assessments",
            "Assessment storage",
            assessments_status,
            assessments["error"]
            or f"{assessments['count']} assessment(s) stored.",
            latency_ms=assessments["latency_ms"],
        ),
        _component(
            "audit",
            "Audit storage",
            audit_status,
            audits["error"] or f"{audits['count']} event(s) recorded.",
            latency_ms=audits["latency_ms"],
        ),
    ]

    statuses = {component["status"] for component in components}
    if "outage" in statuses:
        overall_status = "outage"
    elif "degraded" in statuses:
        overall_status = "degraded"
    else:
        overall_status = "operational"

    uptime_seconds = time.time() - _PROCESS_STARTED
    virustotal = (
        "Configured"
        if os.getenv("VIRUSTOTAL_API_KEY")
        else "Not configured"
    )

    return {
        "status": overall_status,
        "status_label": _STATUS_LABELS.get(overall_status, "Unknown"),
        "checked_at": now.strftime("%b %d, %Y %H:%M:%S UTC"),
        "checked_at_iso": now.isoformat(),
        "uptime_seconds": int(uptime_seconds),
        "uptime_label": _format_duration(uptime_seconds),
        "components": components,
        "component_map": {
            component["key"]: component for component in components
        },
        "metrics": {
            "profiles_total": (
                None if profiles["error"] else profiles["count"]
            ),
            "assessments_total": (
                None if assessments["error"] else assessments["count"]
            ),
            "assessments_today": (
                None if assessments_today["error"] else assessments_today["count"]
            ),
            "audit_events_total": None if audits["error"] else audits["count"],
            "database_latency_ms": profiles["latency_ms"],
        },
        "environment": [
            {"label": "Application", "value": "DeceptiScan"},
            {"label": "Python", "value": platform.python_version()},
            {"label": "Flask", "value": _package_version("Flask")},
            {"label": "Platform", "value": platform.platform()},
            {"label": "Server time", "value": now.strftime("%b %d, %Y %H:%M UTC")},
            {"label": "VirusTotal", "value": virustotal},
        ],
    }


def collect_health(
    *,
    client: Client | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Return cached system health data, refreshing when stale."""
    now = time.monotonic()
    with _cache_lock:
        if not force and _cache["data"] is not None and now < _cache["expires"]:
            return _cache["data"]

    data = _collect(client)

    with _cache_lock:
        _cache["data"] = data
        _cache["expires"] = time.monotonic() + CACHE_TTL

    return data
