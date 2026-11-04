from flask import Blueprint, redirect, render_template, session, url_for

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/dashboard")
def index():
    user = session.get("user")
    if not user:
        return redirect(url_for("auth.login"))

    return render_template("dashboard/index.html", user=user)
