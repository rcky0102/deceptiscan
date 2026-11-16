"""Friendly, non-leaking error responses for HTML and JSON clients."""

from __future__ import annotations

from flask import (
    Flask,
    current_app,
    g,
    jsonify,
    make_response,
    render_template,
    request,
)
from werkzeug.exceptions import HTTPException

_MESSAGES: dict[int, tuple[str, str]] = {
    400: ("Bad request", "The request could not be processed."),
    401: ("Sign-in required", "Please sign in to continue."),
    403: ("Access denied", "You do not have permission to view this page."),
    404: ("Page not found", "The page you requested could not be found."),
    405: ("Method not allowed", "That action is not allowed on this page."),
    413: (
        "File too large",
        "The file you tried to upload is larger than the 12 MB limit.",
    ),
    429: (
        "Too many requests",
        "Too many requests. Please wait a moment and try again.",
    ),
    500: (
        "Something went wrong",
        "An unexpected error occurred. Please try again.",
    ),
}


def _wants_json() -> bool:
    if request.is_json:
        return True
    accept = request.headers.get("Accept", "").lower()
    return "application/json" in accept and "text/html" not in accept


def _response(status: int, message: str):
    title = _MESSAGES.get(status, ("Request failed", ""))[0]

    if _wants_json():
        body = jsonify({"ok": False, "error": message})
    else:
        body = render_template(
            "errors/error.html",
            status_code=status,
            title=title,
            message=message,
        )

    return make_response(body, status)


def register_error_handlers(app: Flask) -> None:
    @app.errorhandler(HTTPException)
    def handle_http_exception(exc: HTTPException):
        status = exc.code or 500
        _title, default_message = _MESSAGES.get(
            status, ("Request failed", "The request could not be completed.")
        )
        message = default_message

        if status in (400, 429) and exc.description:
            message = exc.description

        response = _response(status, message)

        if status == 429:
            retry_after = getattr(g, "retry_after", None)
            if retry_after:
                response.headers["Retry-After"] = str(retry_after)

        return response

    @app.errorhandler(Exception)
    def handle_unexpected_exception(exc: Exception):
        if isinstance(exc, HTTPException):
            return handle_http_exception(exc)

        current_app.logger.exception("Unhandled request error")
        return _response(500, _MESSAGES[500][1])
