from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.services.assessment_store import (
    AssessmentStoreError,
    assessment_stats,
    empty_stats,
    get_assessment,
    list_assessments,
    save_assessment,
)
from app.services.auth_service import supabase_for_session
from app.services.pdf_report import assessment_pdf, insights_pdf
from app.services.scan_service import ScanError, scan_url

dashboard_bp = Blueprint("dashboard", __name__)

_LEVELS = ("high", "medium", "low")


def _current_user():
    return session.get("user")


def _is_admin(user) -> bool:
    return bool(user) and user.get("role") == "admin"


def _store_client():
    """Return a Supabase client authenticated with the current session.

    Returns ``None`` when the session has no usable tokens; the store then
    falls back to the shared client and reports a friendly error.
    """
    try:
        return supabase_for_session(session)
    except Exception:
        current_app.logger.warning(
            "Could not restore the Supabase session for assessments",
            exc_info=True,
        )
        return None


def _pdf_response(pdf: bytes, filename: str) -> Response:
    response = Response(pdf, mimetype="application/pdf")
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    response.headers["Cache-Control"] = "no-store"
    return response


@dashboard_bp.route("/dashboard")
def index():
    user = _current_user()
    if not user:
        return redirect(url_for("auth.login"))

    if _is_admin(user):
        return redirect(url_for("dashboard.admin"))
    return redirect(url_for("dashboard.analyst"))


@dashboard_bp.route("/scan")
def scan():
    user = _current_user()
    if not user:
        return redirect(url_for("auth.login"))

    return render_template("analyst/scan.html", user=user)


@dashboard_bp.post("/scan/analyze")
def analyze_scan():
    user = _current_user()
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

    try:
        result["assessment_id"] = save_assessment(
            user["id"], result, client=_store_client()
        )
        result["saved"] = True
    except Exception as exc:
        current_app.logger.warning("Could not save the assessment for %r: %s", raw, exc)
        result["assessment_id"] = None
        result["saved"] = False
        result["save_error"] = str(exc)

    return jsonify(result)


@dashboard_bp.get("/analyst/dashboard")
def analyst():
    user = _current_user()
    if not user:
        return redirect(url_for("auth.login"))
    if _is_admin(user):
        return redirect(url_for("dashboard.admin"))

    store_error = None
    try:
        stats = assessment_stats(user["id"], client=_store_client())
    except AssessmentStoreError as exc:
        current_app.logger.warning("Could not load assessment stats: %s", exc)
        stats = empty_stats()
        store_error = str(exc)

    return render_template(
        "analyst/dashboard.html", user=user, stats=stats, store_error=store_error
    )


@dashboard_bp.get("/analyst/assessments")
def assessments():
    user = _current_user()
    if not user:
        return redirect(url_for("auth.login"))

    include_all = _is_admin(user)
    level = request.args.get("level")
    search = (request.args.get("q") or "").strip() or None
    if level not in _LEVELS:
        level = None

    store_error = None
    items = []
    stats = empty_stats()

    try:
        client = _store_client()
        items = list_assessments(
            user["id"],
            include_all=include_all,
            level=level,
            search=search,
            limit=200,
            client=client,
        )
        stats = assessment_stats(user["id"], include_all=include_all, client=client)
    except AssessmentStoreError as exc:
        current_app.logger.warning("Could not load assessments: %s", exc)
        store_error = str(exc)

    return render_template(
        "analyst/assessments.html",
        user=user,
        assessments=items,
        stats=stats,
        active_level=level,
        search=search or "",
        store_error=store_error,
    )


@dashboard_bp.get("/analyst/insights")
def insights():
    user = _current_user()
    if not user:
        return redirect(url_for("auth.login"))

    include_all = _is_admin(user)
    store_error = None
    try:
        stats = assessment_stats(user["id"], include_all=include_all, client=_store_client())
    except AssessmentStoreError as exc:
        current_app.logger.warning("Could not load assessment insights: %s", exc)
        stats = empty_stats()
        store_error = str(exc)

    return render_template(
        "analyst/insights.html", user=user, stats=stats, store_error=store_error
    )


@dashboard_bp.get("/assessments/<assessment_id>/export.pdf")
def assessment_export(assessment_id):
    user = _current_user()
    if not user:
        return redirect(url_for("auth.login"))

    try:
        assessment = get_assessment(
            assessment_id,
            user["id"],
            include_all=_is_admin(user),
            client=_store_client(),
        )
    except AssessmentStoreError as exc:
        current_app.logger.warning("Could not load assessment %s: %s", assessment_id, exc)
        abort(503, description=str(exc))

    if assessment is None:
        abort(404)

    pdf = assessment_pdf(assessment, user_name=user.get("name", ""))
    filename = f"deceptiscan-assessment-{assessment_id[:8]}.pdf"
    return _pdf_response(pdf, filename)


@dashboard_bp.get("/insights/export.pdf")
def insights_export():
    user = _current_user()
    if not user:
        return redirect(url_for("auth.login"))

    try:
        stats = assessment_stats(
            user["id"], include_all=_is_admin(user), client=_store_client()
        )
    except AssessmentStoreError as exc:
        current_app.logger.warning("Could not export insights: %s", exc)
        abort(503, description=str(exc))

    pdf = insights_pdf(stats, user_name=user.get("name", ""))
    return _pdf_response(pdf, "deceptiscan-risk-insights.pdf")


@dashboard_bp.route("/admin/dashboard")
def admin():
    user = _current_user()
    if not user:
        return redirect(url_for("auth.login"))
    if not _is_admin(user):
        return redirect(url_for("dashboard.analyst"))

    store_error = None
    try:
        stats = assessment_stats(None, include_all=True, client=_store_client())
    except AssessmentStoreError as exc:
        current_app.logger.warning("Could not load platform assessment stats: %s", exc)
        stats = empty_stats()
        store_error = str(exc)

    return render_template(
        "admin/dashboard.html", user=user, stats=stats, store_error=store_error
    )
