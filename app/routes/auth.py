"""Unified Authentication Routes for Employee, Administrator, and Customer portals."""
from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from app.constants import ACTOR_ADMIN, ACTOR_CUSTOMER, ACTOR_EMPLOYEE, DEPARTMENTS
from app.models.employee import Administrator
from app.services.authentication import (
    authenticate_actor,
    bind_flask_session,
    create_password_reset_token,
    logout_current_actor,
    register_customer,
    register_employee_request,
    reset_password_with_token,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


def _auto_detect_portal(identifier: str) -> str:
    """Detect whether login identifier belongs to Admin, Employee (@tueh.com), or Customer."""
    ident = (identifier or "").strip().lower()
    allowed_domain = current_app.config.get("ALLOWED_EMAIL_DOMAIN", "@tueh.com")
    if ident.endswith(allowed_domain):
        if Administrator.query.filter_by(email=ident).first():
            return ACTOR_ADMIN
        return ACTOR_EMPLOYEE
    return ACTOR_CUSTOMER


@auth_bp.route("/login", methods=["GET", "POST"])
def unified_login():
    """Single unified login page for Employee, Administrator, and Customer."""
    if request.method == "POST":
        ident = (
            request.form.get("identifier")
            or request.form.get("email")
            or request.form.get("username")
            or ""
        ).strip().lower()
        password = request.form.get("password", "")
        portal = _auto_detect_portal(ident)
        default_dev = "DEV_BROWSER_WIN" if portal == ACTOR_CUSTOMER else "DEV_CORP_WIN_01"
        default_loc = "Mumbai-IN" if portal == ACTOR_CUSTOMER else "Mumbai-HQ"
        device_id = request.form.get("device_id") or default_dev
        location = request.form.get("location") or default_loc

        res = authenticate_actor(
            portal_type=portal,
            username_or_email=ident,
            password=password,
            device_id=device_id,
            location=location,
        )
        if res["ok"]:
            bind_flask_session(res)
            if portal == ACTOR_ADMIN:
                flash("Signed in to Administrator Security Control Panel.", "success")
                return redirect(url_for("admin.dashboard"))
            if portal == ACTOR_EMPLOYEE:
                flash(f"Credentials verified for {res['actor'].full_name}. Complete the security gate.", "info")
                return redirect(url_for("dlp.access_gate"))
            flash(f"Welcome back, {res['actor'].full_name}.", "success")
            return redirect(url_for("customer.dashboard"))
        flash(res["error"], "danger")
    return render_template("auth/unified_login.html", departments=DEPARTMENTS)


@auth_bp.route("/employee/register", methods=["POST"])
def employee_register():
    try:
        emp = register_employee_request(
            full_name=request.form.get("full_name", ""),
            email=request.form.get("email", ""),
            password=request.form.get("password", ""),
            department=request.form.get("department", ""),
        )
        flash(
            f"Registration submitted for {emp.email} ({emp.department}). An administrator must approve the account before login.",
            "success",
        )
    except Exception as exc:
        flash(str(exc), "danger")
    return redirect(url_for("auth.unified_login"))


@auth_bp.route("/customer/register", methods=["GET", "POST"])
def customer_register():
    if request.method == "POST":
        try:
            cust = register_customer(
                full_name=request.form.get("full_name", ""),
                email=request.form.get("email", ""),
                username=request.form.get("username", ""),
                password=request.form.get("password", ""),
                phone=request.form.get("phone", ""),
                address=request.form.get("address", ""),
                account_type=request.form.get("account_type", "SAVINGS"),
                bank_name=request.form.get("bank_name", ""),
                account_year=request.form.get("account_year", ""),
                department=request.form.get("department", ""),
            )
            flash(
                f"Registration successful! Your Customer ID is {cust.customer_code} (Department: {cust.department}). Please sign in.",
                "success",
            )
            return redirect(url_for("auth.unified_login"))
        except Exception as exc:
            flash(str(exc), "danger")
    return render_template("auth/customer_register.html", departments=DEPARTMENTS)


@auth_bp.route("/customer/login", methods=["GET", "POST"])
def customer_login():
    if request.method == "POST":
        res = authenticate_actor(
            portal_type=ACTOR_CUSTOMER,
            username_or_email=request.form.get("username") or request.form.get("identifier") or "",
            password=request.form.get("password", ""),
            device_id=request.form.get("device_id", "DEV_BROWSER_WIN"),
            location=request.form.get("location", "Mumbai-IN"),
        )
        if res["ok"]:
            bind_flask_session(res)
            flash(f"Welcome back, {res['actor'].full_name}.", "success")
            return redirect(url_for("customer.dashboard"))
        flash(res["error"], "danger")
    return render_template("auth/unified_login.html", departments=DEPARTMENTS)


@auth_bp.route("/customer/forgot-password", methods=["GET", "POST"])
def forgot_password():
    demo_token = None
    if request.method == "POST":
        email = request.form.get("email", "")
        token = create_password_reset_token(email)
        if token:
            demo_token = token
            flash("Demonstration reset token generated below (simulated email dispatch).", "info")
        else:
            flash("If an account matches that email, a reset instruction has been issued.", "info")
    return render_template("auth/forgot_password.html", demo_token=demo_token)


@auth_bp.route("/customer/reset-password", methods=["GET", "POST"])
def reset_password():
    token = request.args.get("token", "") or request.form.get("token", "")
    if request.method == "POST":
        try:
            ok = reset_password_with_token(token, request.form.get("new_password", ""))
            if ok:
                flash("Your password has been reset. Please sign in.", "success")
                return redirect(url_for("auth.unified_login"))
            flash("Invalid or expired reset token.", "danger")
        except Exception as exc:
            flash(str(exc), "danger")
    return render_template("auth/reset_password.html", token=token)


@auth_bp.route("/employee/login", methods=["GET", "POST"])
def employee_login():
    if request.method == "POST":
        ident = request.form.get("email") or request.form.get("identifier") or request.form.get("username") or ""
        res = authenticate_actor(
            portal_type=ACTOR_EMPLOYEE,
            username_or_email=ident,
            password=request.form.get("password", ""),
            device_id=request.form.get("device_id", "DEV_CORP_WIN_01"),
            location=request.form.get("location", "Mumbai-HQ"),
        )
        if res["ok"]:
            bind_flask_session(res)
            flash(f"Signed in as {res['actor'].full_name} ({res['actor_role']}). Please complete the security verification.", "info")
            return redirect(url_for("dlp.access_gate"))
        flash(res["error"], "danger")
    return render_template("auth/unified_login.html", departments=DEPARTMENTS)


@auth_bp.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        ident = request.form.get("email") or request.form.get("identifier") or request.form.get("username") or ""
        res = authenticate_actor(
            portal_type=ACTOR_ADMIN,
            username_or_email=ident,
            password=request.form.get("password", ""),
            device_id=request.form.get("device_id", "DEV_CORP_WIN_01"),
            location=request.form.get("location", "Mumbai-HQ"),
        )
        if res["ok"]:
            bind_flask_session(res)
            flash("Signed in to Administrator Security Control Panel.", "success")
            return redirect(url_for("admin.dashboard"))
        flash(res["error"], "danger")
    return render_template("auth/unified_login.html", departments=DEPARTMENTS)


@auth_bp.route("/logout")
def logout():
    logout_current_actor()
    flash("You have been securely signed out.", "info")
    return redirect(url_for("public.home"))
