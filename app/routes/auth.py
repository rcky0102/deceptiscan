import re

from flask import Blueprint, redirect, render_template, request, session, url_for

from app.services.auth_service import (
    AccountError,
    authenticate_account,
    register_account,
)

auth_bp = Blueprint("auth", __name__)

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def dashboard_endpoint(user):
    return "dashboard.admin" if user.get("role") == "admin" else "dashboard.analyst"


def _field(name):
    return (request.form.get(name) or "").strip()


def _valid_contact(contact):
    digits = re.sub(r"\D", "", contact)
    return 7 <= len(digits) <= 15


def _initials(profile):
    first = (profile.first_name or "").strip()[:1]
    last = (profile.last_name or "").strip()[:1]
    return (first + last).upper() or "DS"


def _session_user(profile, email):
    return {
        "id": profile.id,
        "name": profile.full_name or email,
        "email": email,
        "initials": _initials(profile),
        "role": profile.role,
        "role_label": "Administrator" if profile.role == "admin" else "Analyst",
    }


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    current_user = session.get("user")
    if current_user:
        return redirect(url_for(dashboard_endpoint(current_user)))

    error = None

    if request.method == "POST":
        email = _field("email").lower()
        password = request.form.get("password") or ""

        if not email or not password:
            error = "Enter your email and password."
        else:
            try:
                result = authenticate_account(email=email, password=password)
            except AccountError as exc:
                error = str(exc)
            else:
                session.clear()
                session["user"] = _session_user(result.profile, result.email)
                session.permanent = bool(request.form.get("remember"))
                return redirect(url_for(dashboard_endpoint(session["user"])))

    return render_template(
        "auth/login.html",
        error=error,
        form=request.form,
        registered=request.args.get("registered") == "1",
        confirmation_required=request.args.get("confirm") == "1",
    )


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    error = None

    if request.method == "POST":
        first_name = _field("first_name")
        middle_name = _field("middle_name") or None
        last_name = _field("last_name")
        email = _field("email").lower()
        contact = _field("contact")
        region = _field("region")
        province = _field("province")
        city = _field("city")
        barangay = _field("barangay")
        street_address = _field("street_address")
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        accepted_terms = request.form.get("terms")

        if len(first_name) < 2:
            error = "Enter your first name."
        elif len(last_name) < 2:
            error = "Enter your last name."
        elif not EMAIL_PATTERN.match(email):
            error = "Enter a valid email address."
        elif not _valid_contact(contact):
            error = "Enter a valid contact number."
        elif not region or not province or not city or not barangay:
            error = "Select your complete address."
        elif not street_address:
            error = "Enter your street address."
        elif len(password) < 8:
            error = "Use at least 8 characters for your password."
        elif password != confirm_password:
            error = "The passwords do not match."
        elif not accepted_terms:
            error = "Accept the terms to continue."
        else:
            try:
                result = register_account(
                    email=email,
                    password=password,
                    first_name=first_name,
                    middle_name=middle_name,
                    last_name=last_name,
                    contact=contact,
                    region=region,
                    province=province,
                    city=city,
                    barangay=barangay,
                    street_address=street_address,
                )
            except AccountError as exc:
                error = str(exc)
            else:
                params = {"registered": 1}
                if result.confirmation_required:
                    params["confirm"] = 1
                return redirect(url_for("auth.login", **params))

    return render_template("auth/register.html", error=error, form=request.form)


@auth_bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
