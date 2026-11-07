from flask import (
    Blueprint,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.services.scan_service import ScanError, scan_url

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/dashboard")
def index():
    user = session.get("user")
    if not user:
        return redirect(url_for("auth.login"))

    if user.get("role") == "admin":
        return redirect(url_for("dashboard.admin"))
    return redirect(url_for("dashboard.analyst"))


@dashboard_bp.route("/scan")
def scan():
    user = session.get("user")
    if not user:
        return redirect(url_for("auth.login"))

    return render_template("analyst/scan.html", user=user)


@dashboard_bp.post("/scan/analyze")
def analyze_scan():
    user = session.get("user")
    if not user:
        return jsonify({"ok": False, "error": "Your session expired. Sign in again."}), 401

    payload = request.get_json(silent=True) or request.form
    raw = (payload.get("url") or "").strip()

    try:
        result = scan_url(raw)
    except ScanError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except Exception:
        current_app.logger.exception("Scan failed for %r", raw)
        return (
            jsonify(
                {
                    "ok": False,
                    "error": "The scan could not be completed. Please try again.",
                }
            ),
            500,
        )

    return jsonify(result)


@dashboard_bp.route("/analyst/dashboard")
def analyst():
    user = session.get("user")
    if not user:
        return redirect(url_for("auth.login"))
    if user.get("role") == "admin":
        return redirect(url_for("dashboard.admin"))

    return render_template("analyst/dashboard.html", user=user)


@dashboard_bp.route("/admin/dashboard")
def admin():
    user = session.get("user")
    if not user:
        return redirect(url_for("auth.login"))
    if user.get("role") != "admin":
        return redirect(url_for("dashboard.analyst"))

    return render_template("admin/dashboard.html", user=user)
