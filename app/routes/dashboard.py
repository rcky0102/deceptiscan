import json
from datetime import datetime, timezone

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.models import ROLES, Profile, admin_user_emails
from app.services.assessment_store import (
    AssessmentStoreError,
    assessment_counts_by_user,
    assessment_stats,
    delete_assessment,
    empty_stats,
    get_assessment,
    list_assessments,
    save_assessment,
)
from app.services.audit_store import (
    CATEGORIES as AUDIT_CATEGORIES,
    AuditStoreError,
    event_page,
    list_events,
    record_event,
)
from app.services.auth_service import supabase_for_session
from app.services.backup_service import BackupError, export_backup, import_backup
from app.services.security_store import (
    EVENT_TYPES as SECURITY_EVENT_TYPES,
    SEVERITIES as SECURITY_SEVERITIES,
    SecurityStoreError,
    mark_alerts_reviewed,
    record_security_event,
    security_event_page,
)
from app.services.system_health import collect_health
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


def _log_audit(
    action,
    category,
    description,
    *,
    actor=None,
    target_id=None,
    target_name=None,
    metadata=None,
    client=None,
) -> None:
    """Best-effort audit logging: never block the user's action."""
    actor = actor or _current_user() or {}
    try:
        record_event(
            actor_id=actor.get("id"),
            actor_name=actor.get("name") or actor.get("email") or "System",
            action=action,
            category=category,
            description=description,
            target_id=target_id,
            target_name=target_name,
            metadata=metadata,
            client=client if client is not None else _store_client(),
        )
    except Exception as exc:
        current_app.logger.warning(
            "Could not record audit event %s: %s", action, exc
        )


_USERS_PER_PAGE = 20
_USER_STATUSES = ("all", "enabled", "disabled")


def _profile_search_text(profile: Profile, email: str = "") -> str:
    return " ".join(
        part
        for part in (
            profile.full_name,
            email,
            profile.contact,
            profile.role,
        )
        if part
    ).lower()


def _active_admin_count(profiles) -> int:
    return sum(
        1
        for profile in profiles
        if profile.role == "admin" and not profile.is_archived
    )


def _user_metrics(profiles) -> dict[str, int]:
    return {
        "total": len(profiles),
        "admins": sum(
            1
            for profile in profiles
            if profile.role == "admin" and not profile.is_archived
        ),
        "analysts": sum(
            1
            for profile in profiles
            if profile.role == "analyst" and not profile.is_archived
        ),
        "archived": sum(1 for profile in profiles if profile.is_archived),
    }


def _assessment_owners(client) -> dict[str, str]:
    """Map assessment ``user_id`` values to display names for admins."""
    try:
        profiles = Profile.list_all(include_archived=True, client=client)
    except Exception:
        profiles = []

    emails = {}
    try:
        emails = admin_user_emails(client=client)
    except Exception:
        pass

    owners = {}
    for profile in profiles:
        if not profile.id:
            continue
        owners[profile.id] = (
            profile.full_name
            or emails.get(profile.id, "")
            or profile.id[:8]
        )
    return owners


def _render_assessments(user, template, *, include_all):
    level = request.args.get("level")
    search = (request.args.get("q") or "").strip() or None
    if level not in _LEVELS:
        level = None
    sort = (request.args.get("sort") or "newest").strip().lower()
    if sort not in {"newest", "oldest", "score_desc", "score_asc"}:
        sort = "newest"
    try:
        page = int(request.args.get("page", "1"))
    except (TypeError, ValueError):
        page = 1
    try:
        per_page = int(request.args.get("per_page", "10"))
    except (TypeError, ValueError):
        per_page = 10
    per_page = max(5, min(per_page, 50))
    page = max(1, page)

    store_error = None
    items = []
    stats = empty_stats()
    owners = {}
    total = 0
    pages = 1

    try:
        client = _store_client()
        all_items = list_assessments(
            user["id"],
            include_all=include_all,
            level=level,
            search=search,
            limit=1000,
            client=client,
        )
        if sort == "oldest":
            all_items.sort(key=lambda item: (item.get("created_at") or ""))
        elif sort == "score_desc":
            all_items.sort(key=lambda item: (-(item.get("score") or 0), item.get("created_at") or ""), reverse=False)
        elif sort == "score_asc":
            all_items.sort(key=lambda item: ((item.get("score") or 0), item.get("created_at") or ""))
        else:
            all_items.sort(key=lambda item: (item.get("created_at") or ""), reverse=True)

        total = len(all_items)
        pages = max(1, (total + per_page - 1) // per_page)
        page = min(page, pages)
        start = (page - 1) * per_page
        items = all_items[start : start + per_page]

        stats = assessment_stats(user["id"], include_all=include_all, client=client)
        if include_all:
            owners = _assessment_owners(client)
    except AssessmentStoreError as exc:
        current_app.logger.warning("Could not load assessments: %s", exc)
        store_error = str(exc)

    page_start = ((page - 1) * per_page + 1) if total else 0
    page_end = min(page * per_page, total)

    return render_template(
        template,
        user=user,
        assessments=items,
        stats=stats,
        active_level=level,
        search=search or "",
        sort=sort,
        page=page,
        pages=pages,
        per_page=per_page,
        total_filtered=total,
        page_start=page_start,
        page_end=page_end,
        store_error=store_error,
        owners=owners,
    )


def _render_insights(user, template, *, include_all):
    store_error = None
    try:
        stats = assessment_stats(
            user["id"], include_all=include_all, client=_store_client()
        )
    except AssessmentStoreError as exc:
        current_app.logger.warning("Could not load assessment insights: %s", exc)
        stats = empty_stats()
        store_error = str(exc)

    return render_template(
        template, user=user, stats=stats, store_error=store_error
    )


def _users_redirect():
    target = (request.form.get("next") or request.args.get("next") or "").strip()
    if target.startswith("/admin/users"):
        return redirect(target)
    return redirect(url_for("dashboard.users"))


def _security_redirect():
    target = (request.form.get("next") or request.args.get("next") or "").strip()
    if target.startswith("/admin/security"):
        return redirect(target)
    return redirect(url_for("dashboard.security_logs"))


def _assessments_redirect():
    """Return to the caller's assessment list, preserving any filters."""
    target = (request.form.get("next") or request.args.get("next") or "").strip()
    if target.startswith(
        ("/analyst/assessments", "/admin/assessments", "/assessments")
    ):
        return redirect(target)
    user = _current_user()
    if _is_admin(user):
        return redirect(url_for("dashboard.admin_assessments"))
    return redirect(url_for("dashboard.assessments"))


def _admin_guard():
    """Return the signed-in admin, a redirect response, or ``None``."""
    user = _current_user()
    if not user:
        return None, redirect(url_for("auth.login"))
    if not _is_admin(user):
        return None, redirect(url_for("dashboard.analyst"))
    return user, None


def _target_profile(user_id, client):
    """Load a profile, returning a flash message on failure instead of raising."""
    try:
        return Profile.get(user_id, client=client), None
    except Exception:
        current_app.logger.exception("Could not load profile %s", user_id)
        return None, "The user could not be loaded. Please try again."


@dashboard_bp.get("/admin/users")
def users():
    user, response = _admin_guard()
    if response is not None:
        return response

    role = (request.args.get("role") or "").strip().lower()
    status = (request.args.get("status") or "all").strip().lower()
    search = (request.args.get("q") or "").strip()
    if status == "active":
        status = "enabled"
    elif status == "archived":
        status = "disabled"
    if role not in ROLES:
        role = None
    if status not in _USER_STATUSES:
        status = "all"

    profiles = []
    emails = {}
    activity = {}
    store_error = None
    email_error = None
    client = _store_client()

    try:
        profiles = Profile.list_all(include_archived=True, client=client)
    except Exception as exc:
        current_app.logger.warning("Could not load user directory: %s", exc)
        store_error = "The user directory is unavailable right now."

    if not store_error:
        try:
            emails = admin_user_emails(client=client)
        except Exception as exc:
            current_app.logger.warning("Could not load user emails: %s", exc)
            email_error = (
                "Login emails are unavailable. Apply the admin user emails "
                "migration to show them."
            )

        try:
            activity = assessment_counts_by_user(client=client)
        except AssessmentStoreError as exc:
            current_app.logger.warning(
                "Could not load per-user assessment counts: %s", exc
            )

    query = search.lower()
    filtered = []
    for profile in profiles:
        if role and profile.role != role:
            continue
        if status == "enabled" and profile.is_archived:
            continue
        if status == "disabled" and not profile.is_archived:
            continue
        email = emails.get(profile.id or "", "")
        if query and query not in _profile_search_text(profile, email):
            continue
        filtered.append(profile)

    try:
        per_page = int(request.args.get("per_page", str(_USERS_PER_PAGE)))
    except (TypeError, ValueError):
        per_page = _USERS_PER_PAGE
    per_page = max(10, min(per_page, 100))

    total_filtered = len(filtered)
    pages = max(1, (total_filtered + per_page - 1) // per_page)
    try:
        page = int(request.args.get("page", "1"))
    except (TypeError, ValueError):
        page = 1
    page = max(1, min(page, pages))

    start = (page - 1) * per_page
    rows = []
    for profile in filtered[start : start + per_page]:
        entry = activity.get(profile.id or "", {})
        rows.append(
            {
                "profile": profile,
                "email": emails.get(profile.id or "", ""),
                "scan_count": entry.get("count", 0),
                "last_scan": entry.get("last"),
            }
        )

    page_start = start + 1 if rows else 0
    page_end = start + len(rows)

    return render_template(
        "admin/users.html",
        user=user,
        rows=rows,
        metrics=_user_metrics(profiles),
        store_error=store_error,
        email_error=email_error,
        search=search,
        active_role=role or "",
        active_status=status,
        page=page,
        pages=pages,
        per_page=per_page,
        page_start=page_start,
        page_end=page_end,
        total_filtered=total_filtered,
        is_self_id=user.get("id"),
    )


@dashboard_bp.post("/admin/users/<user_id>/role")
def update_user_role(user_id):
    user, response = _admin_guard()
    if response is not None:
        return response

    new_role = (request.form.get("role") or "").strip().lower()
    if new_role not in ROLES:
        flash("Choose a valid role.", "error")
        return _users_redirect()

    client = _store_client()
    target, error = _target_profile(user_id, client)
    if error:
        flash(error, "error")
        return _users_redirect()
    if target is None:
        flash("That user no longer exists.", "error")
        return _users_redirect()
    if target.id == user.get("id"):
        flash("You cannot change your own role. Ask another administrator.", "error")
        return _users_redirect()
    if target.role == new_role:
        flash("That user already has the selected role.", "info")
        return _users_redirect()

    if target.role == "admin" and not target.is_archived and new_role != "admin":
        try:
            profiles = Profile.list_all(include_archived=True, client=client)
        except Exception:
            profiles = []
        if _active_admin_count(profiles) <= 1:
            flash("At least one active administrator is required.", "error")
            return _users_redirect()

    try:
        updated = Profile.update(target.id, role=new_role, client=client)
    except Exception as exc:
        current_app.logger.warning(
            "Could not change role for %s: %s", target.id, exc
        )
        flash("The role could not be updated. Please try again.", "error")
        return _users_redirect()

    label = "an administrator" if new_role == "admin" else "an analyst"
    display_name = updated.full_name or "The user"
    previous_role = "administrator" if target.role == "admin" else "analyst"
    new_role_label = "administrator" if new_role == "admin" else "analyst"
    _log_audit(
        "role_change",
        "role",
        f"changed {display_name}'s role from {previous_role} to {new_role_label}.",
        target_id=updated.id,
        target_name=display_name,
        metadata={"from": target.role, "to": new_role},
        client=client,
    )
    flash(f"{display_name} is now {label}.", "success")
    return _users_redirect()


@dashboard_bp.post("/admin/users/<user_id>/archive")
def archive_user(user_id):
    user, response = _admin_guard()
    if response is not None:
        return response

    client = _store_client()
    target, error = _target_profile(user_id, client)
    if error:
        flash(error, "error")
        return _users_redirect()
    if target is None:
        flash("That user no longer exists.", "error")
        return _users_redirect()
    if target.id == user.get("id"):
        flash("You cannot archive your own account.", "error")
        return _users_redirect()
    if target.is_archived:
        flash("That account is already archived.", "info")
        return _users_redirect()

    if target.role == "admin":
        try:
            profiles = Profile.list_all(include_archived=True, client=client)
        except Exception:
            profiles = []
        if _active_admin_count(profiles) <= 1:
            flash("At least one active administrator is required.", "error")
            return _users_redirect()

    try:
        updated = Profile.update(target.id, is_archived=True, client=client)
    except Exception as exc:
        current_app.logger.warning(
            "Could not archive profile %s: %s", target.id, exc
        )
        flash("The account could not be archived. Please try again.", "error")
        return _users_redirect()

    display_name = updated.full_name or "The account"
    _log_audit(
        "archive",
        "account",
        f"archived {display_name}'s account.",
        target_id=updated.id,
        target_name=display_name,
        client=client,
    )
    flash(f"{display_name} has been archived and can no longer sign in.", "success")
    return _users_redirect()


@dashboard_bp.post("/admin/users/<user_id>/restore")
def restore_user(user_id):
    user, response = _admin_guard()
    if response is not None:
        return response

    client = _store_client()
    target, error = _target_profile(user_id, client)
    if error:
        flash(error, "error")
        return _users_redirect()
    if target is None:
        flash("That user no longer exists.", "error")
        return _users_redirect()
    if not target.is_archived:
        flash("That account is already active.", "info")
        return _users_redirect()

    try:
        updated = Profile.update(target.id, is_archived=False, client=client)
    except Exception as exc:
        current_app.logger.warning(
            "Could not restore profile %s: %s", target.id, exc
        )
        flash("The account could not be restored. Please try again.", "error")
        return _users_redirect()

    display_name = updated.full_name or "The account"
    _log_audit(
        "restore",
        "account",
        f"restored {display_name}'s account.",
        target_id=updated.id,
        target_name=display_name,
        client=client,
    )
    flash(f"{display_name} has been restored.", "success")
    return _users_redirect()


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
    if _is_admin(user):
        return redirect(url_for("dashboard.admin_scan"))

    return render_template("analyst/scan.html", user=user)


@dashboard_bp.get("/admin/scan")
def admin_scan():
    user, response = _admin_guard()
    if response is not None:
        return response

    store_error = None
    recent = []
    try:
        recent = list_assessments(
            None, include_all=True, limit=3, client=_store_client()
        )
    except AssessmentStoreError as exc:
        current_app.logger.warning("Could not load recent admin scans: %s", exc)
        store_error = str(exc)

    return render_template(
        "admin/scan.html",
        user=user,
        recent_assessments=recent,
        store_error=store_error,
    )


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

    store_client = _store_client()
    try:
        result["assessment_id"] = save_assessment(
            user["id"], result, client=store_client
        )
        result["saved"] = True
    except Exception as exc:
        current_app.logger.warning("Could not save the assessment for %r: %s", raw, exc)
        result["assessment_id"] = None
        result["saved"] = False
        result["save_error"] = str(exc)

    host = (result.get("url") or {}).get("host") or raw
    _log_audit(
        "scan",
        "assessment",
        f"ran an assessment on {host}.",
        actor=user,
        target_id=result.get("assessment_id"),
        target_name=host,
        metadata={
            "url": raw,
            "score": result.get("score"),
            "level": result.get("level"),
            "saved": result.get("saved", False),
        },
        client=store_client,
    )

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
    if _is_admin(user):
        return redirect(url_for("dashboard.admin_assessments"))

    return _render_assessments(user, "analyst/assessments.html", include_all=False)


@dashboard_bp.get("/admin/assessments")
def admin_assessments():
    user, response = _admin_guard()
    if response is not None:
        return response

    return _render_assessments(user, "admin/assessments.html", include_all=True)


@dashboard_bp.get("/analyst/insights")
def insights():
    user = _current_user()
    if not user:
        return redirect(url_for("auth.login"))
    if _is_admin(user):
        return redirect(url_for("dashboard.admin_insights"))

    return _render_insights(user, "analyst/insights.html", include_all=False)


@dashboard_bp.get("/admin/insights")
def admin_insights():
    user, response = _admin_guard()
    if response is not None:
        return response

    return _render_insights(user, "admin/insights.html", include_all=True)


@dashboard_bp.get("/admin/audit")
def audit_log():
    user, response = _admin_guard()
    if response is not None:
        return response

    category = (request.args.get("category") or "").strip().lower()
    if category not in AUDIT_CATEGORIES:
        category = None
    search = (request.args.get("q") or "").strip()

    try:
        page = int(request.args.get("page", "1"))
    except (TypeError, ValueError):
        page = 1
    try:
        per_page = int(request.args.get("per_page", "25"))
    except (TypeError, ValueError):
        per_page = 25
    per_page = max(10, min(per_page, 100))

    events = []
    result = {"items": [], "total": 0, "page": 1, "pages": 1, "per_page": per_page}
    audit_error = None

    try:
        result = event_page(
            page=page,
            per_page=per_page,
            category=category,
            search=search or None,
            client=_store_client(),
        )
        events = result["items"]
    except AuditStoreError as exc:
        current_app.logger.warning("Could not load the audit log: %s", exc)
        audit_error = str(exc)

    page_start = (result["page"] - 1) * result["per_page"] + 1 if events else 0
    page_end = page_start + len(events) - 1 if events else 0

    return render_template(
        "admin/audit.html",
        user=user,
        audit_events=events,
        audit_error=audit_error,
        search=search,
        active_category=category or "",
        page=result["page"],
        pages=result["pages"],
        per_page=result["per_page"],
        total_events=result["total"],
        page_start=page_start,
        page_end=page_end,
    )


@dashboard_bp.get("/admin/security")
def security_logs():
    user, response = _admin_guard()
    if response is not None:
        return response

    event_type = (request.args.get("type") or "").strip().lower()
    if event_type not in SECURITY_EVENT_TYPES:
        event_type = None
    severity = (request.args.get("severity") or "").strip().lower()
    if severity not in SECURITY_SEVERITIES:
        severity = None
    account_status = (request.args.get("status") or "").strip().lower()
    if account_status not in ("enabled", "disabled"):
        account_status = None
    search = (request.args.get("q") or "").strip()

    try:
        page = int(request.args.get("page", "1"))
    except (TypeError, ValueError):
        page = 1
    try:
        per_page = int(request.args.get("per_page", "25"))
    except (TypeError, ValueError):
        per_page = 25
    per_page = max(10, min(per_page, 100))

    client = _store_client()
    result = {"items": [], "total": 0, "page": 1, "pages": 1, "per_page": per_page}
    security_error = None

    profiles = {}
    profile_by_email = {}
    try:
        directory = Profile.list_all(include_archived=True, client=client)
        profiles = {profile.id: profile for profile in directory if profile.id}
    except Exception:
        current_app.logger.warning(
            "Could not load the account directory for the security log", exc_info=True
        )

    account_ids = None
    if account_status is not None:
        if not profiles:
            account_status = None
        else:
            account_ids = [
                profile_id
                for profile_id, profile in profiles.items()
                if profile_id
                and (
                    profile.is_archived
                    if account_status == "disabled"
                    else not profile.is_archived
                )
            ]

    try:
        result = security_event_page(
            page=page,
            per_page=per_page,
            event_type=event_type,
            severity=severity,
            search=search or None,
            account_ids=account_ids,
            client=client,
        )
    except SecurityStoreError as exc:
        current_app.logger.warning("Could not load the security log: %s", exc)
        security_error = str(exc)

    try:
        emails = admin_user_emails(client=client)
        for profile_id, email in emails.items():
            profile = profiles.get(profile_id)
            if profile is not None and email:
                profile_by_email[email.strip().lower()] = profile
    except Exception:
        current_app.logger.warning(
            "Could not load login emails for the security log", exc_info=True
        )

    # If the directory could not be listed, load just the profiles referenced
    # by the visible events so the enable/disable controls still render.
    if not profiles:
        for event in result["items"]:
            user_id = event.get("user_id")
            if not user_id or user_id in profiles:
                continue
            try:
                loaded = Profile.get(user_id, client=client)
            except Exception:
                continue
            if loaded is not None:
                profiles[loaded.id] = loaded

    rows = []
    for event in result["items"]:
        profile = profiles.get(event.get("user_id") or "")
        if profile is None:
            profile = profile_by_email.get((event.get("email") or "").lower())
        rows.append({"event": event, "profile": profile})

    page_start = (result["page"] - 1) * result["per_page"] + 1 if rows else 0
    page_end = page_start + len(rows) - 1 if rows else 0

    return render_template(
        "admin/security.html",
        user=user,
        rows=rows,
        is_self_id=user.get("id"),
        security_error=security_error,
        search=search,
        active_type=event_type or "",
        active_severity=severity or "",
        active_status=account_status or "",
        page=result["page"],
        pages=result["pages"],
        per_page=result["per_page"],
        total_events=result["total"],
        page_start=page_start,
        page_end=page_end,
    )


@dashboard_bp.post("/admin/security/acknowledge")
def security_acknowledge():
    user, response = _admin_guard()
    if response is not None:
        return response

    try:
        reviewed = mark_alerts_reviewed(client=_store_client())
    except SecurityStoreError as exc:
        flash(str(exc), "error")
    else:
        flash(
            f"Marked {reviewed} security alert{'' if reviewed == 1 else 's'} as reviewed.",
            "success",
        )
    return _security_redirect()


@dashboard_bp.post("/admin/security/<user_id>/disable")
def security_disable_user(user_id):
    user, response = _admin_guard()
    if response is not None:
        return response

    client = _store_client()
    target, error = _target_profile(user_id, client)
    if error:
        flash(error, "error")
        return _security_redirect()
    if target is None:
        flash("That user no longer exists.", "error")
        return _security_redirect()
    if target.id == user.get("id"):
        flash("You cannot disable your own account.", "error")
        return _security_redirect()
    if target.is_archived:
        flash("That account is already disabled.", "info")
        return _security_redirect()

    if target.role == "admin":
        try:
            profiles = Profile.list_all(include_archived=True, client=client)
        except Exception:
            profiles = []
        if _active_admin_count(profiles) <= 1:
            flash("At least one active administrator is required.", "error")
            return _security_redirect()

    try:
        updated = Profile.update(target.id, is_archived=True, client=client)
    except Exception as exc:
        current_app.logger.warning(
            "Could not disable profile %s: %s", target.id, exc
        )
        flash("The account could not be disabled. Please try again.", "error")
        return _security_redirect()

    emails = {}
    try:
        emails = admin_user_emails(client=client)
    except Exception:
        pass

    email = emails.get(updated.id, "")
    display_name = updated.full_name or email or "The account"
    try:
        record_security_event(
            event_type="account_disabled",
            severity="critical",
            description=(
                f"disabled {display_name}'s account from the security log."
            ),
            email=email or None,
            user_id=updated.id,
            metadata={"source": "security_logs"},
            client=client,
        )
    except SecurityStoreError as exc:
        current_app.logger.warning(
            "Could not record the account disable event: %s", exc
        )

    _log_audit(
        "disable_account",
        "account",
        f"disabled {display_name}'s account from the security log.",
        target_id=updated.id,
        target_name=display_name,
        client=client,
    )
    flash(
        f"{display_name} has been disabled and can no longer sign in.",
        "success",
    )
    return _security_redirect()


@dashboard_bp.post("/admin/security/<user_id>/enable")
def security_enable_user(user_id):
    user, response = _admin_guard()
    if response is not None:
        return response

    client = _store_client()
    target, error = _target_profile(user_id, client)
    if error:
        flash(error, "error")
        return _security_redirect()
    if target is None:
        flash("That user no longer exists.", "error")
        return _security_redirect()
    if not target.is_archived:
        flash("That account is already active.", "info")
        return _security_redirect()

    try:
        updated = Profile.update(target.id, is_archived=False, client=client)
    except Exception as exc:
        current_app.logger.warning(
            "Could not enable profile %s: %s", target.id, exc
        )
        flash("The account could not be enabled. Please try again.", "error")
        return _security_redirect()

    emails = {}
    try:
        emails = admin_user_emails(client=client)
    except Exception:
        pass

    email = emails.get(updated.id, "")
    display_name = updated.full_name or email or "The account"
    try:
        record_security_event(
            event_type="account_enabled",
            severity="info",
            description=(
                f"re-enabled {display_name}'s account from the security log."
            ),
            email=email or None,
            user_id=updated.id,
            metadata={"source": "security_logs"},
            client=client,
        )
    except SecurityStoreError as exc:
        current_app.logger.warning(
            "Could not record the account enable event: %s", exc
        )

    _log_audit(
        "enable_account",
        "account",
        f"re-enabled {display_name}'s account from the security log.",
        target_id=updated.id,
        target_name=display_name,
        client=client,
    )
    flash(f"{display_name} has been enabled.", "success")
    return _security_redirect()


@dashboard_bp.get("/admin/system")
def system_health():
    user, response = _admin_guard()
    if response is not None:
        return response

    health_error = None
    try:
        health = collect_health(
            client=_store_client(),
            force=request.args.get("refresh") == "1",
        )
    except Exception:
        current_app.logger.exception("Could not collect system health")
        health = None
        health_error = (
            "System telemetry could not be collected right now. "
            "Please try again."
        )

    return render_template(
        "admin/system.html",
        user=user,
        health=health,
        health_error=health_error,
    )


@dashboard_bp.get("/admin/backup")
def backup_recovery():
    user, response = _admin_guard()
    if response is not None:
        return response
    return render_template("admin/backup.html", user=user)


@dashboard_bp.get("/admin/system/backup/export")
def system_backup_export():
    user, response = _admin_guard()
    if response is not None:
        return response

    try:
        payload = export_backup()
    except BackupError as exc:
        flash(str(exc), "error")
        return redirect(url_for("dashboard.backup_recovery"))

    filename = f"deceptiscan-backup-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.json"
    body = json.dumps(payload, ensure_ascii=False, indent=2, default=str)
    response = Response(body, mimetype="application/json")
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    response.headers["Cache-Control"] = "no-store"

    _log_audit(
        "export_backup",
        "system",
        "exported a database backup.",
        target_name="database",
        metadata={"tables": payload.get("tables", []), "counts": payload.get("counts", {})},
    )
    return response


@dashboard_bp.post("/admin/system/backup/import")
def system_backup_import():
    user, response = _admin_guard()
    if response is not None:
        return response

    upload = request.files.get("backup_file")
    if upload is None or not (upload.filename or "").strip():
        flash("Choose a backup JSON file to import.", "error")
        return redirect(url_for("dashboard.backup_recovery"))

    raw = upload.read()
    if not raw:
        flash("The selected backup file is empty.", "error")
        return redirect(url_for("dashboard.backup_recovery"))
    if len(raw) > 20 * 1024 * 1024:
        flash("The backup file is too large (max 20 MB).", "error")
        return redirect(url_for("dashboard.backup_recovery"))

    try:
        payload = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        flash("The backup file is not valid JSON.", "error")
        return redirect(url_for("dashboard.backup_recovery"))

    try:
        imported = import_backup(payload)
    except BackupError as exc:
        flash(str(exc), "error")
        return redirect(url_for("dashboard.backup_recovery"))

    _log_audit(
        "import_backup",
        "system",
        "imported a database backup.",
        target_name="database",
        metadata={"counts": imported, "filename": (upload.filename or "")[:120]},
    )
    total = sum(imported.values())
    flash(f"Database backup imported ({total} record(s) restored).", "success")
    return redirect(url_for("dashboard.backup_recovery"))


@dashboard_bp.post("/assessments/<assessment_id>/delete")
def delete_assessment_route(assessment_id):
    user = _current_user()
    if not user:
        return redirect(url_for("auth.login"))

    include_all = _is_admin(user)
    client = _store_client()

    try:
        assessment = get_assessment(
            assessment_id, user["id"], include_all=include_all, client=client
        )
    except AssessmentStoreError as exc:
        current_app.logger.warning(
            "Could not load assessment %s for deletion: %s", assessment_id, exc
        )
        flash("The assessment could not be loaded. Please try again.", "error")
        return _assessments_redirect()

    if assessment is None:
        flash("That assessment no longer exists.", "error")
        return _assessments_redirect()

    try:
        deleted = delete_assessment(
            assessment_id, user["id"], include_all=include_all, client=client
        )
    except AssessmentStoreError as exc:
        current_app.logger.warning(
            "Could not delete assessment %s: %s", assessment_id, exc
        )
        flash("The assessment could not be deleted. Please try again.", "error")
        return _assessments_redirect()

    if not deleted:
        flash("That assessment no longer exists.", "error")
        return _assessments_redirect()

    target_name = (assessment.get("url") or {}).get("host") or assessment_id
    _log_audit(
        "delete",
        "assessment",
        f"deleted the assessment for {target_name}.",
        actor=user,
        target_id=assessment_id,
        target_name=target_name,
        metadata={"score": assessment.get("score"), "level": assessment.get("level")},
        client=client,
    )
    flash(f"The assessment for {target_name} was deleted.", "success")
    return _assessments_redirect()


@dashboard_bp.get("/assessments/<assessment_id>/export.pdf")
def assessment_export(assessment_id):
    user = _current_user()
    if not user:
        return redirect(url_for("auth.login"))

    store_client = _store_client()
    try:
        assessment = get_assessment(
            assessment_id,
            user["id"],
            include_all=_is_admin(user),
            client=store_client,
        )
    except AssessmentStoreError as exc:
        current_app.logger.warning("Could not load assessment %s: %s", assessment_id, exc)
        abort(503, description=str(exc))

    if assessment is None:
        abort(404)

    pdf = assessment_pdf(assessment, user_name=user.get("name", ""))
    filename = f"deceptiscan-assessment-{assessment_id[:8]}.pdf"

    target_name = (assessment.get("url") or {}).get("host") or assessment_id
    _log_audit(
        "export",
        "export",
        f"exported the assessment report for {target_name}.",
        actor=user,
        target_id=assessment_id,
        target_name=target_name,
        metadata={"format": "pdf"},
        client=store_client,
    )

    return _pdf_response(pdf, filename)


@dashboard_bp.get("/insights/export.pdf")
def insights_export():
    user = _current_user()
    if not user:
        return redirect(url_for("auth.login"))

    store_client = _store_client()
    try:
        stats = assessment_stats(
            user["id"], include_all=_is_admin(user), client=store_client
        )
    except AssessmentStoreError as exc:
        current_app.logger.warning("Could not export insights: %s", exc)
        abort(503, description=str(exc))

    pdf = insights_pdf(stats, user_name=user.get("name", ""))

    _log_audit(
        "export",
        "export",
        "exported the risk insights report.",
        actor=user,
        metadata={"format": "pdf", "assessments": stats.get("total", 0)},
        client=store_client,
    )

    return _pdf_response(pdf, "deceptiscan-risk-insights.pdf")


@dashboard_bp.route("/admin/dashboard")
def admin():
    user = _current_user()
    if not user:
        return redirect(url_for("auth.login"))
    if not _is_admin(user):
        return redirect(url_for("dashboard.analyst"))

    client = _store_client()
    store_error = None
    try:
        stats = assessment_stats(None, include_all=True, client=client)
    except AssessmentStoreError as exc:
        current_app.logger.warning("Could not load platform assessment stats: %s", exc)
        stats = empty_stats()
        store_error = str(exc)

    profiles = []
    emails = {}
    activity = {}
    directory_error = None
    email_error = None
    try:
        profiles = Profile.list_all(include_archived=True, client=client)
    except Exception as exc:
        current_app.logger.warning("Could not load platform users: %s", exc)
        directory_error = "The user directory is unavailable right now."

    if not directory_error:
        try:
            emails = admin_user_emails(client=client)
        except Exception as exc:
            current_app.logger.warning("Could not load platform user emails: %s", exc)
            email_error = (
                "Login emails are unavailable. Apply the admin user emails "
                "migration to show them."
            )

        try:
            activity = assessment_counts_by_user(client=client)
        except AssessmentStoreError as exc:
            current_app.logger.warning(
                "Could not load per-user assessment counts: %s", exc
            )

    recent_users = []
    for profile in profiles[:5]:
        entry = activity.get(profile.id or "", {})
        recent_users.append(
            {
                "profile": profile,
                "email": emails.get(profile.id or "", ""),
                "scan_count": entry.get("count", 0),
                "last_scan": entry.get("last"),
            }
        )

    audit_events = []
    audit_error = None
    try:
        audit_events = list_events(limit=25, client=client)
    except AuditStoreError as exc:
        current_app.logger.warning("Could not load audit events: %s", exc)
        audit_error = str(exc)

    try:
        health = collect_health(client=client)
    except Exception:
        current_app.logger.exception("Could not collect system health")
        health = None

    return render_template(
        "admin/dashboard.html",
        user=user,
        stats=stats,
        store_error=store_error,
        user_metrics=_user_metrics(profiles),
        recent_users=recent_users,
        directory_error=directory_error,
        email_error=email_error,
        audit_events=audit_events,
        audit_error=audit_error,
        health=health,
    )
