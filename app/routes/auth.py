from flask import Blueprint, redirect, render_template, request, session, url_for

auth_bp = Blueprint("auth", __name__)

DEMO_USERS = {
    "1": {
        "name": "Demo Analyst",
        "email": "analyst@deceptiscan.app",
        "initials": "DA",
        "role": "analyst",
        "role_label": "Analyst",
    },
    "2": {
        "name": "Demo Admin",
        "email": "admin@deceptiscan.app",
        "initials": "AD",
        "role": "admin",
        "role_label": "Administrator",
    },
}


def dashboard_endpoint(user):
    return "dashboard.admin" if user.get("role") == "admin" else "dashboard.analyst"


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    current_user = session.get("user")
    if current_user:
        return redirect(url_for(dashboard_endpoint(current_user)))

    error = None

    if request.method == "POST":
        email = (request.form.get("email") or "").strip()

        if email in DEMO_USERS:
            user = dict(DEMO_USERS[email])
            session["user"] = user
            return redirect(url_for(dashboard_endpoint(user)))

        error = "Use 1 for the Analyst dashboard or 2 for the Admin dashboard. No password is required."

    return render_template(
        "auth/login.html",
        error=error,
        form=request.form,
        registered=request.args.get("registered") == "1",
    )


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    error = None

    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        email = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        accepted_terms = request.form.get("terms")

        if len(name) < 2:
            error = "Enter your full name."
        elif "@" not in email or "." not in email.rsplit("@", 1)[-1]:
            error = "Enter a valid email address."
        elif len(password) < 8:
            error = "Use at least 8 characters for your password."
        elif password != confirm_password:
            error = "The passwords do not match."
        elif not accepted_terms:
            error = "Accept the terms to continue."
        else:
            return redirect(url_for("auth.login", registered=1))

    return render_template("auth/register.html", error=error, form=request.form)


@auth_bp.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("auth.login"))
