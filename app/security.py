"""Session-based CSRF protection and baseline security headers."""

from __future__ import annotations

import hmac
import secrets
from html import escape
from urllib.parse import urlsplit, urlunsplit

from flask import (
    Flask,
    abort,
    g,
    jsonify,
    redirect,
    request,
    session,
)
from markupsafe import Markup

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
SESSION_TOKEN_KEY = "_csrf_token"
FORM_FIELD_NAME = "csrf_token"
HEADER_NAMES = ("X-CSRFToken", "X-CSRF-Token")

_CSP_TEMPLATE = (
    "default-src 'self'; "
    "base-uri 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'; "
    "script-src 'self' 'nonce-{nonce}'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data: https:; "
    "connect-src 'self'"
)


def generate_csrf_token() -> str:
    """Return the session CSRF token, creating one when needed."""
    token = session.get(SESSION_TOKEN_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[SESSION_TOKEN_KEY] = token
    return token


def csrf_field() -> Markup:
    """Render a hidden input carrying the current CSRF token."""
    value = escape(generate_csrf_token(), quote=True)
    return Markup(
        f'<input type="hidden" name="{FORM_FIELD_NAME}" value="{value}">'
    )


def _submitted_token() -> str | None:
    token = request.form.get(FORM_FIELD_NAME)
    if token:
        return token

    for header in HEADER_NAMES:
        token = request.headers.get(header)
        if token:
            return token

    return None


def _wants_json() -> bool:
    if request.is_json:
        return True
    accept = request.headers.get("Accept", "").lower()
    return "application/json" in accept and "text/html" not in accept


def _csrf_failure():
    message = (
        "Your session is invalid or has expired. "
        "Refresh the page and try again."
    )
    if _wants_json():
        return jsonify({"ok": False, "error": message}), 400
    abort(400, description=message)


def _nonce() -> str:
    nonce = getattr(g, "csp_nonce", None)
    if not nonce:
        nonce = secrets.token_urlsafe(16)
        g.csp_nonce = nonce
    return nonce


def _https_url() -> str:
    parts = urlsplit(request.url)
    return urlunsplit(("https", parts.netloc, parts.path, parts.query, ""))


def init_security(app: Flask) -> None:
    """Register CSRF checks, template helpers, and response headers."""

    @app.context_processor
    def inject_security_helpers():
        return {
            "csrf_token": generate_csrf_token,
            "csrf_field": csrf_field,
            "csp_nonce": _nonce,
        }

    @app.before_request
    def enforce_https():
        if not app.config.get("FORCE_HTTPS"):
            return None
        if request.is_secure:
            return None
        return redirect(_https_url(), code=308)

    @app.before_request
    def protect_from_csrf():
        if request.method in SAFE_METHODS:
            return None

        expected = session.get(SESSION_TOKEN_KEY)
        supplied = _submitted_token()

        if (
            not expected
            or not supplied
            or not hmac.compare_digest(str(expected), str(supplied))
        ):
            return _csrf_failure()

        return None

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Referrer-Policy", "strict-origin-when-cross-origin"
        )
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            _CSP_TEMPLATE.format(nonce=_nonce()),
        )

        if request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )

        return response
