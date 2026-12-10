"""Lightweight per-client rate limiting for sensitive endpoints.

This is a defense-in-depth layer on top of the database-backed sign-in
lockout. Buckets live in process memory, so a multi-process deployment
should front the app with a shared limiter (or a reverse proxy) as well.
"""

from __future__ import annotations

import math
import threading
import time
from collections import deque

from flask import Flask, abort, g, jsonify, request

# endpoint -> (max requests, window in seconds)
RULES: dict[str, tuple[int, int]] = {
    "auth.login": (10, 60),
    "auth.register": (5, 300),
    "auth.complete_profile_submit": (5, 300),
    "auth.mfa_verify": (10, 300),
    "auth.mfa_cancel": (20, 60),
    "auth.logout": (20, 60),
    "dashboard.analyze_scan": (20, 60),
    "dashboard.delete_assessment_route": (30, 60),
    "dashboard.update_user_role": (30, 60),
    "dashboard.archive_user": (30, 60),
    "dashboard.restore_user": (30, 60),
    "dashboard.security_acknowledge": (30, 60),
    "dashboard.security_disable_user": (30, 60),
    "dashboard.security_enable_user": (30, 60),
    "profile.save": (20, 60),
    "profile.save_avatar": (10, 300),
    "profile.delete_avatar": (10, 300),
    "profile.enroll_mfa": (10, 300),
    "profile.verify_mfa": (10, 300),
    "profile.disable_mfa_route": (10, 300),
    "profile.connect_google": (10, 300),
    "profile.disconnect_google": (10, 300),
    "address.regions": (120, 60),
    "address.provinces": (120, 60),
    "address.cities": (120, 60),
    "address.barangays": (120, 60),
}

_LOCK = threading.Lock()
_BUCKETS: dict[tuple[str, str], deque[float]] = {}
_MAX_BUCKETS = 10_000


def _wants_json() -> bool:
    if request.is_json:
        return True
    accept = request.headers.get("Accept", "").lower()
    return "application/json" in accept and "text/html" not in accept


def _too_many(retry_after: int):
    message = "Too many requests. Please wait a moment and try again."
    g.retry_after = retry_after

    if _wants_json():
        response = jsonify({"ok": False, "error": message})
        response.status_code = 429
        response.headers["Retry-After"] = str(retry_after)
        return response

    abort(429, description=message)


def _prune(now: float, window: int) -> None:
    stale = [
        key
        for key, bucket in _BUCKETS.items()
        if not bucket or bucket[-1] <= now - window
    ]
    for key in stale:
        _BUCKETS.pop(key, None)


def init_rate_limiting(app: Flask) -> None:
    @app.before_request
    def limit_sensitive_requests():
        if not app.config.get("RATE_LIMIT_ENABLED", True):
            return None

        endpoint = request.endpoint
        if not endpoint or endpoint == "static":
            return None

        rule = RULES.get(endpoint)
        if rule is None:
            return None

        limit, window = rule
        client = request.remote_addr or "unknown"
        key = (client, endpoint)
        now = time.monotonic()

        with _LOCK:
            bucket = _BUCKETS.get(key)
            if bucket is None:
                if len(_BUCKETS) >= _MAX_BUCKETS:
                    _prune(now, window)
                bucket = deque()
                _BUCKETS[key] = bucket

            cutoff = now - window
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(
                    1, math.ceil(bucket[0] + window - now)
                )
                return _too_many(retry_after)

            bucket.append(now)

        return None
