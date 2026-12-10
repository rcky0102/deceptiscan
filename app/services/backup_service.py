"""Database backup export/import for the admin console.

Backups are JSON snapshots of core Supabase tables. This is designed for
administrative portability inside this app (not a full PostgreSQL dump).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from supabase import Client

from app.config.supabase import supabase

__all__ = [
    "BackupError",
    "BACKUP_TABLES",
    "export_backup",
    "import_backup",
]

BACKUP_TABLES = ("profiles", "assessments", "audit_logs", "security_logs")
_PAGE_SIZE = 1000


class BackupError(RuntimeError):
    """Raised when a backup cannot be exported or imported."""


def _client(client: Client | None) -> Client:
    # Prefer explicit client; fallback to server-side trusted client.
    return client or supabase


def _friendly_error(exc: Exception) -> str:
    text = str(exc)
    if "Could not find the table" in text or "PGRST205" in text:
        return "A backup table is missing. Apply the latest Supabase migrations first."
    if "permission denied" in text.lower() or "42501" in text:
        return "Database backup permission was denied. Check the server Supabase key."
    if "JWT" in text or "401" in text:
        return "The server could not authenticate with Supabase for backup access."
    return "The database backup operation failed."


def _fetch_all(table: str, *, client: Client | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    start = 0
    while True:
        try:
            response = (
                _client(client)
                .table(table)
                .select("*")
                .order("created_at", desc=False)
                .range(start, start + _PAGE_SIZE - 1)
                .execute()
            )
        except Exception as exc:
            if "created_at" in str(exc) and start == 0:
                # Fallback for tables/views without created_at ordering.
                try:
                    response = (
                        _client(client)
                        .table(table)
                        .select("*")
                        .range(start, start + _PAGE_SIZE - 1)
                        .execute()
                    )
                except Exception as inner:
                    raise BackupError(_friendly_error(inner)) from inner
            else:
                raise BackupError(_friendly_error(exc)) from exc

        batch = response.data or []
        rows.extend(batch)
        if len(batch) < _PAGE_SIZE:
            break
        start += _PAGE_SIZE
    return rows


def export_backup(*, client: Client | None = None) -> dict[str, Any]:
    """Return a JSON-serializable backup payload."""
    data = {}
    counts = {}
    for table in BACKUP_TABLES:
        rows = _fetch_all(table, client=client)
        data[table] = rows
        counts[table] = len(rows)

    return {
        "format": "deceptiscan-db-backup",
        "version": 1,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "tables": list(BACKUP_TABLES),
        "counts": counts,
        "data": data,
    }


def _validate_payload(payload: Any) -> dict[str, list[dict[str, Any]]]:
    if not isinstance(payload, dict):
        raise BackupError("The backup file must contain a JSON object.")
    if payload.get("format") != "deceptiscan-db-backup":
        raise BackupError("This file is not a DeceptiScan database backup.")

    data = payload.get("data")
    if not isinstance(data, dict):
        raise BackupError("The backup file is missing table data.")

    cleaned: dict[str, list[dict[str, Any]]] = {}
    for table in BACKUP_TABLES:
        rows = data.get(table, [])
        if rows is None:
            rows = []
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise BackupError(f"Backup table '{table}' must be a list of records.")
        cleaned[table] = rows
    return cleaned


def _upsert_rows(
    table: str,
    rows: list[dict[str, Any]],
    *,
    client: Client | None = None,
) -> int:
    if not rows:
        return 0
    db = _client(client)
    total = 0
    chunk_size = 200
    for i in range(0, len(rows), chunk_size):
        chunk = rows[i : i + chunk_size]
        try:
            db.table(table).upsert(chunk).execute()
        except Exception as exc:
            raise BackupError(
                f"Could not import '{table}': {_friendly_error(exc)}"
            ) from exc
        total += len(chunk)
    return total


def import_backup(
    payload: Any,
    *,
    client: Client | None = None,
) -> dict[str, int]:
    """Import a validated backup payload. Returns per-table row counts."""
    data = _validate_payload(payload)
    # Import in dependency-safe order.
    order = ("profiles", "assessments", "audit_logs", "security_logs")
    imported: dict[str, int] = {}
    for table in order:
        imported[table] = _upsert_rows(table, data.get(table, []), client=client)
    return imported
