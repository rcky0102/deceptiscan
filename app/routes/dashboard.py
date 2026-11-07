from flask import Blueprint, redirect, render_template, session, url_for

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
