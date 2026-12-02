"""Progressive Web App endpoints: manifest, service worker, offline page."""

from flask import Blueprint, current_app, render_template

pwa_bp = Blueprint("pwa", __name__)

_SERVICE_WORKER_ALLOWED = "/"


@pwa_bp.get("/manifest.webmanifest")
def manifest():
    body = render_template("pwa/manifest.webmanifest")
    response = current_app.response_class(
        body, mimetype="application/manifest+json"
    )
    response.headers["Cache-Control"] = "public, max-age=3600"
    return response


@pwa_bp.get("/sw.js")
def service_worker():
    body = render_template("pwa/sw.js")
    response = current_app.response_class(body, mimetype="text/javascript")
    response.headers["Cache-Control"] = "no-cache"
    response.headers["Service-Worker-Allowed"] = _SERVICE_WORKER_ALLOWED
    return response


@pwa_bp.get("/offline")
def offline():
    return render_template("pages/offline.html")
