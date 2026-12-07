"""
Authentication, Authorization, Lockout Protection, and Session Lifecycle Service.
Enforces backend role and permission checks across Customer, Employee, and Admin portals.
Never stores or logs plaintext passwords.
"""
from datetime import timedelta
from functools import wraps
from flask import abort, current_app, flash, g, redirect, request, session as flask_session, url_for
from app.constants import ACTOR_ADMIN, ACTOR_CUSTOMER, ACTOR_EMPLOYEE, DEPARTMENTS
from app.extensions import db
from app.models.account import Account
from app.models.customer import Customer
from app.models.employee import Administrator, Employee
from app.models.resource import Role
from app.models.session import Session as DBSession
from app.services.alert_service import create_unified_alert
from app.services.audit_logger import record_audit
from app.services.behaviour_monitor import analyze_and_record_login
from app.services.notification_service import create_notification, notify_admins
from app.services.session_monitor import create_user_session, end_user_session
from app.utils import generate_code, hash_password, mask_account_number, utcnow, verify_password


def find_department_employee(department: str) -> Employee | None:
    """Return an active employee assigned to the given department."""
    dept = (department or "").strip()
    if not dept:
        return None
    return (
        Employee.query.filter_by(department=dept, account_status="ACTIVE")
        .order_by(Employee.id.asc())
        .first()
    )


def register_customer(
    *,
    full_name: str,
    email: str,
    username: str,
    password: str,
    phone: str = "",
    address: str = "",
    bank_name: str = "DataShield Bank",
    account_year: int | str = 2026,
    department: str = "Accounts",
    account_type: str = "SAVINGS",
    initial_deposit: float = 25000.0,
) -> Customer:
    """Register a customer account with bank details, department, and automatic employee assignment."""
    email_clean = (email or "").strip().lower()
    username_clean = (username or "").strip().lower()
    name_clean = (full_name or "").strip()
    bank_clean = (bank_name or "DataShield Bank").strip()[:100]
    dept_clean = (department or "Accounts").strip()

    if not name_clean or not email_clean or not username_clean:
        raise ValueError("Full name, email, and username are required.")
    if dept_clean not in DEPARTMENTS:
        raise ValueError("Please select a valid department or service area.")
    try:
        year_int = int(account_year or 2026)
        if year_int < 1980 or year_int > 2035:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError("Please enter a valid account year (1980-2035).")
    if Customer.query.filter((Customer.email == email_clean) | (Customer.username == username_clean)).first():
        raise ValueError("An account with this email or username already exists.")
    if len(password or "") < 8:
        raise ValueError("Password must be at least 8 characters long.")

    cust_role = Role.query.filter_by(code="CUSTOMER").first()
    if not cust_role:
        raise RuntimeError("System roles not initialized.")

    assigned_emp = find_department_employee(dept_clean)

    cust = Customer(
        customer_code=generate_code("CUST", 6),
        full_name=name_clean,
        email=email_clean,
        username=username_clean,
        password_hash=hash_password(password),
        phone=phone.strip(),
        address=address.strip(),
        bank_name=bank_clean,
        account_year=year_int,
        department=dept_clean,
        assigned_employee_id=assigned_emp.id if assigned_emp else None,
        pan_masked="XX***0000X",
        kyc_status="VERIFIED",
        role_id=cust_role.id,
        account_status="ACTIVE",
        is_synthetic=False,
        created_at=utcnow(),
    )
    db.session.add(cust)
    db.session.flush()

    acct_num = f"409100{cust.id:06d}"
    acct = Account(
        account_number=acct_num,
        account_number_masked=mask_account_number(acct_num),
        customer_id=cust.id,
        account_type=account_type if account_type in {"SAVINGS", "CURRENT"} else "SAVINGS",
        balance=round(max(0.0, float(initial_deposit)), 2),
        currency="INR",
        branch_name=f"{bank_clean} ({dept_clean})",
        status="ACTIVE",
        is_synthetic=False,
    )
    db.session.add(acct)
    db.session.flush()

    emp_note = f" Assigned to {assigned_emp.full_name} ({dept_clean})." if assigned_emp else ""
    create_notification(
        recipient_type=ACTOR_CUSTOMER,
        recipient_code=cust.customer_code,
        category="WELCOME",
        severity="INFO",
        title="Welcome to DataShield Bank",
        message=f"Your {acct.account_type} account ({acct.account_number_masked}) at {bank_clean} is active.{emp_note}",
        related_ref=cust.customer_code,
    )
    record_audit(
        event_type="CUSTOMER_REGISTERED",
        actor_type=ACTOR_CUSTOMER,
        actor_code=cust.customer_code,
        actor_role="CUSTOMER",
        resource_ref=cust.customer_code,
        action_details=f"Registered customer {cust.username} ({dept_clean}) with account {acct.account_number_masked}",
        security_decision="ALLOW",
        commit=False,
    )
    db.session.commit()
    return cust


def register_employee_request(
    *,
    full_name: str,
    email: str,
    password: str,
    department: str,
) -> Employee:
    """Submit a @tueh.com employee access registration request (PENDING until Admin approves)."""
    email_clean = (email or "").strip().lower()
    name_clean = (full_name or "").strip()[:100]
    dept_clean = (department or "").strip()
    allowed_domain = current_app.config.get("ALLOWED_EMAIL_DOMAIN", "@tueh.com")
    valid_depts = set(DEPARTMENTS)

    if not name_clean or not email_clean.endswith(allowed_domain) or len(password or "") < 12 or dept_clean not in valid_depts:
        raise ValueError(f"Provide a name, {allowed_domain} email, password of at least 12 characters, and a valid department.")

    if Employee.query.filter_by(email=email_clean).first() or Administrator.query.filter_by(email=email_clean).first():
        raise ValueError("This email is already registered or reserved.")

    dept_role_map = {
        "Loans": "FINANCIAL_ANALYST",
        "Accounts": "CSE",
        "Customer Support": "CSE",
        "Finance": "FINANCIAL_ANALYST",
        "IT Security": "SECURITY_ANALYST",
        "Audit": "SENIOR_ANALYST",
        "Operations": "CSE",
        "HR": "MANAGER",
    }
    role_code = dept_role_map.get(dept_clean, "CSE")
    role_obj = Role.query.filter_by(code=role_code).first() or Role.query.filter_by(code="CSE").first()
    if not role_obj:
        raise RuntimeError("System roles not initialized.")

    uname = email_clean.split("@", 1)[0]
    if Employee.query.filter_by(username=uname).first():
        uname = f"{uname}_{generate_code('U', 4).lower()}"

    emp = Employee(
        employee_code=generate_code("TUEH", 4),
        full_name=name_clean,
        email=email_clean,
        username=uname,
        password_hash=hash_password(password),
        role_id=role_obj.id,
        department=dept_clean,
        account_status="PENDING",
        is_synthetic=False,
        created_at=utcnow(),
    )
    db.session.add(emp)
    db.session.flush()

    notify_admins(
        category="REGISTRATION_PENDING",
        title=f"Pending Employee Registration: {email_clean}",
        message=f"{name_clean} ({email_clean}) requested access for department {dept_clean}. Approve in Admin -> Users.",
        severity="INFO",
        related_ref=emp.employee_code,
    )
    record_audit(
        event_type="REGISTRATION_PENDING",
        actor_type=ACTOR_EMPLOYEE,
        actor_code=emp.employee_code,
        actor_role=role_code,
        resource_ref=email_clean,
        action_details=f"New registration request for department {dept_clean}.",
        security_decision="ALLOW",
        commit=False,
    )
    db.session.commit()
    return emp


def authenticate_actor(
    *,
    portal_type: str,
    username_or_email: str,
    password: str,
    device_id: str = "DEV_BROWSER_WIN",
    location: str = "Mumbai-IN",
    force_working_hours: bool | None = None,
) -> dict:
    """
    Authenticate Customer, Employee, or Administrator.
    Enforces @tueh.com email login for Employee/Admin portals, DLP honeytoken locks,
    3-attempt lockout for @tueh.com accounts, UBA login monitoring, and persistent DBSession.
    """
    from app.services.honeytoken_dlp import account_remaining, lock_account

    ident = (username_or_email or "").strip().lower()
    now = utcnow()
    allowed_domain = current_app.config.get("ALLOWED_EMAIL_DOMAIN", "@tueh.com")

    if portal_type in {ACTOR_EMPLOYEE, ACTOR_ADMIN}:
        if not ident.endswith(allowed_domain):
            record_audit(
                event_type="LOGIN_BLOCKED_DOMAIN",
                actor_type=portal_type,
                actor_code=f"UNKNOWN:{ident}",
                actor_role="UNKNOWN",
                resource_ref=ident,
                action_details=f"Rejected non-{allowed_domain} login attempt: {ident}",
                security_decision="BLOCK",
            )
            return {"ok": False, "error": f"Only {allowed_domain} accounts are allowed."}
        lock_thresh = 3
        lock_mins = 5
    else:
        lock_thresh = current_app.config.get("LOCKOUT_THRESHOLD", 5)
        lock_mins = current_app.config.get("LOCKOUT_MINUTES", 15)

    # Check active 5-minute DLP honeytoken lock before password verification (Admin is exempt)
    if portal_type == ACTOR_EMPLOYEE:
        dlp_rem = account_remaining(ident)
        if dlp_rem > 0:
            return {
                "ok": False,
                "locked": True,
                "remaining": dlp_rem,
                "error": f"Account temporarily locked by DataShield. Try again in {dlp_rem} seconds.",
            }

    if portal_type == ACTOR_CUSTOMER:
        actor = Customer.query.filter((Customer.username == ident) | (Customer.email == ident)).first()
        actor_code = actor.customer_code if actor else f"UNKNOWN:{ident}"
    elif portal_type == ACTOR_EMPLOYEE:
        actor = Employee.query.filter(Employee.email == ident).first()
        actor_code = actor.employee_code if actor else f"UNKNOWN:{ident}"
    elif portal_type == ACTOR_ADMIN:
        actor = Administrator.query.filter(Administrator.email == ident).first()
        actor_code = actor.admin_code if actor else f"UNKNOWN:{ident}"
    else:
        return {"ok": False, "error": "Invalid portal type."}

    if not actor:
        analyze_and_record_login(
            actor_type=portal_type,
            actor_code=actor_code,
            actor_role="UNKNOWN",
            success=False,
            device_id=device_id,
            location=location,
            failure_reason="Unknown email",
            force_working_hours=force_working_hours,
        )
        db.session.commit()
        err_msg = (
            "This email is not in the administrator-approved employee dataset."
            if portal_type == ACTOR_EMPLOYEE
            else "Invalid credentials."
        )
        return {"ok": False, "error": err_msg}

    role_code = actor.role.code if actor.role else portal_type

    if actor.account_status == "PENDING":
        return {"ok": False, "error": "Your account is awaiting administrator approval."}

    # Check account status / lockout
    if actor.account_status == "LOCKED" and actor.locked_until and actor.locked_until > now:
        rem_secs = max(1, int((actor.locked_until - now).total_seconds()))
        remaining = rem_secs // 60 + 1
        analyze_and_record_login(
            actor_type=portal_type,
            actor_code=actor_code,
            actor_role=role_code,
            success=False,
            device_id=device_id,
            location=location,
            failure_reason="Account temporarily locked",
            force_working_hours=force_working_hours,
        )
        db.session.commit()
        return {
            "ok": False,
            "locked": True,
            "remaining": rem_secs,
            "error": f"Account temporarily locked by DataShield. Try again in {remaining} minute(s) or contact an administrator.",
        }

    if actor.account_status == "SUSPENDED":
        return {"ok": False, "error": "Account is suspended. Contact an administrator."}

    # Auto-expire previous lockout if window passed
    if actor.account_status == "LOCKED" and actor.locked_until and actor.locked_until <= now:
        actor.account_status = "ACTIVE"
        actor.failed_login_count = 0
        actor.locked_until = None

    if not verify_password(actor.password_hash, password):
        actor.failed_login_count += 1
        progressive_delay = min(16, 2 ** max(0, actor.failed_login_count - 1))
        locked_now = False
        if actor.failed_login_count >= lock_thresh:
            actor.account_status = "LOCKED"
            actor.locked_until = now + timedelta(minutes=lock_mins)
            if portal_type == ACTOR_EMPLOYEE:
                lock_account(actor.email, lock_mins * 60)
            locked_now = True
            create_unified_alert(
                category="User Behaviour",
                alert_type="AUTH_LOCKOUT",
                severity="HIGH",
                actor_type=portal_type,
                actor_code=actor_code,
                affected_user=getattr(actor, "email", actor_code),
                source=f"{device_id} ({location})",
                action_taken="LOCKED",
                title=f"Account Locked After Repeated Failed Logins ({actor_code})",
                description=f"Account {actor_code} was temporarily locked after {actor.failed_login_count} wrong password attempts.",
                dedupe_key=f"AUTH_LOCK:{actor_code}",
                notify_admin=True,
            )

        analyze_and_record_login(
            actor_type=portal_type,
            actor_code=actor_code,
            actor_role=role_code,
            success=False,
            device_id=device_id,
            location=location,
            failure_reason="Invalid password",
            force_working_hours=force_working_hours,
        )
        record_audit(
            event_type="LOGIN_FAILED",
            actor_type=portal_type,
            actor_code=actor_code,
            actor_role=role_code,
            resource_ref=actor_code,
            action_details=f"Failed login attempt #{actor.failed_login_count} from {device_id}",
            security_decision="BLOCK" if locked_now else "WARN",
            commit=False,
        )
        db.session.commit()
        msg = "Incorrect password." if portal_type in {ACTOR_EMPLOYEE, ACTOR_ADMIN} else "Invalid credentials."
        if locked_now:
            msg = f"Three failed attempts. Account locked for {lock_mins} minutes." if lock_thresh == 3 else f"Account locked for {lock_mins} minutes after {lock_thresh} failed login attempts."
        elif actor.failed_login_count >= 2:
            msg = f"Invalid credentials (attempt {actor.failed_login_count}/{lock_thresh}; progressive backoff {progressive_delay}s)."
        return {"ok": False, "locked": locked_now, "remaining": lock_mins * 60 if locked_now else 0, "error": msg}

    # Password verified
    prior_failures = actor.failed_login_count
    actor.failed_login_count = 0
    actor.locked_until = None
    actor.account_status = "ACTIVE"

    login_info = analyze_and_record_login(
        actor_type=portal_type,
        actor_code=actor_code,
        actor_role=role_code,
        success=True,
        device_id=device_id,
        location=location,
        force_working_hours=force_working_hours,
    )

    init_anom = 0.0
    if not login_info["device_familiar"]:
        init_anom += 25.0
    if not login_info["is_working_hours"]:
        init_anom += 15.0
    if prior_failures >= 2 or "SUCCESS_AFTER_MULTIPLE_FAILURES" in login_info["anomalies"]:
        init_anom += 25.0

    db_sess = create_user_session(
        actor_type=portal_type,
        actor_code=actor_code,
        actor_role=role_code,
        device_id=device_id,
        location=location,
        initial_anomaly_score=init_anom,
    )

    if login_info["anomalies"]:
        create_notification(
            recipient_type=portal_type,
            recipient_code=actor_code,
            category="SUSPICIOUS_LOGIN",
            severity="MEDIUM",
            title="New Login Context Detected",
            message=f"Login from device {device_id} ({location}) flagged: {', '.join(login_info['anomalies'])}.",
            related_ref=db_sess.session_code,
        )

    record_audit(
        event_type="LOGIN_SUCCESS",
        actor_type=portal_type,
        actor_code=actor_code,
        actor_role=role_code,
        session_code=db_sess.session_code,
        resource_ref=actor_code,
        action_details=f"Authenticated on {portal_type} portal via {device_id} ({location})",
        security_decision="WARN" if login_info["anomalies"] else "ALLOW",
        evidence_summary=", ".join(login_info["anomalies"]) or "Normal login context",
        commit=False,
    )
    db.session.commit()

    return {
        "ok": True,
        "actor": actor,
        "actor_type": portal_type,
        "actor_code": actor_code,
        "actor_role": role_code,
        "session": db_sess,
        "login_info": login_info,
    }


def bind_flask_session(auth_result: dict) -> None:
    flask_session.clear()
    flask_session.permanent = True
    actor = auth_result["actor"]
    portal = auth_result["actor_type"]
    flask_session["actor_type"] = portal
    flask_session["actor_id"] = actor.id
    flask_session["actor_code"] = auth_result["actor_code"]
    flask_session["actor_role"] = auth_result["actor_role"]
    flask_session["user_email"] = getattr(actor, "email", "")
    flask_session["department"] = getattr(actor, "department", "")
    flask_session["data_unlocked"] = (portal != ACTOR_EMPLOYEE)
    flask_session["db_session_id"] = auth_result["session"].id
    flask_session["db_session_code"] = auth_result["session"].session_code


def load_current_actor() -> None:
    """Populate g.current_actor, g.actor_type, g.actor_role, g.permissions, g.db_session, g.dlp_locked."""
    from app.services.honeytoken_dlp import account_remaining

    g.current_actor = None
    g.actor_type = flask_session.get("actor_type")
    g.actor_code = flask_session.get("actor_code")
    g.actor_role = flask_session.get("actor_role")
    g.permissions = set()
    g.db_session = None
    g.dlp_locked = False
    g.dlp_remaining = 0
    g.dlp_incident_code = flask_session.get("incident_code")

    actor_id = flask_session.get("actor_id")
    if not actor_id or not g.actor_type:
        return

    db_sess_id = flask_session.get("db_session_id")
    if db_sess_id:
        sess = db.session.get(DBSession, db_sess_id)
        if not sess or not sess.is_active:
            flask_session.clear()
            g.actor_type = None
            return
        # Check inactivity timeout
        timeout_mins = current_app.config.get("SESSION_TIMEOUT_MINUTES", 30)
        if (utcnow() - sess.last_activity_at) > timedelta(minutes=timeout_mins):
            end_user_session(sess, "Session expired due to inactivity")
            db.session.commit()
            flask_session.clear()
            g.actor_type = None
            return
        g.db_session = sess

    if g.actor_type == ACTOR_CUSTOMER:
        actor = db.session.get(Customer, actor_id)
    elif g.actor_type == ACTOR_EMPLOYEE:
        actor = db.session.get(Employee, actor_id)
    elif g.actor_type == ACTOR_ADMIN:
        actor = db.session.get(Administrator, actor_id)
    else:
        actor = None

    if not actor or actor.account_status not in {"ACTIVE", "LOCKED"}:
        flask_session.clear()
        g.actor_type = None
        return

    if g.actor_type == ACTOR_EMPLOYEE:
        rem = account_remaining(actor.email)
        if rem > 0:
            g.dlp_locked = True
            g.dlp_remaining = rem
        elif actor.account_status == "LOCKED":
            flask_session.clear()
            g.actor_type = None
            return
    elif actor.account_status != "ACTIVE":
        flask_session.clear()
        g.actor_type = None
        return

    g.current_actor = actor
    if actor.role:
        g.actor_role = actor.role.code
        g.permissions = {p.code for p in actor.role.permissions}


def logout_current_actor() -> None:
    if getattr(g, "db_session", None):
        end_user_session(g.db_session, "User logged out")
        record_audit(
            event_type="LOGOUT",
            actor_type=g.actor_type or "UNKNOWN",
            actor_code=g.actor_code or "UNKNOWN",
            actor_role=g.actor_role or "UNKNOWN",
            session_code=g.db_session.session_code,
            action_details="User logged out and session terminated.",
            security_decision="ALLOW",
            commit=False,
        )
        db.session.commit()
    flask_session.clear()


def require_portal(portal_type: str, required_permission: str | None = None):
    """Backend route decorator enforcing portal role, DLP locks, security gate, and permission checks."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not g.current_actor or g.actor_type != portal_type:
                if request.is_json or request.path.startswith("/api/"):
                    abort(401)
                flash("Please sign in to access this portal.", "warning")
                return redirect(url_for("auth.unified_login"))
            if portal_type == ACTOR_EMPLOYEE and getattr(g, "dlp_locked", False):
                if request.is_json or request.path.startswith("/api/"):
                    from flask import jsonify
                    return jsonify(
                        ok=False,
                        locked=True,
                        remaining=g.dlp_remaining,
                        incident_code=g.dlp_incident_code,
                        error="Account temporarily locked by DataShield DLP.",
                    ), 423
                return redirect(url_for("dlp.access_gate"))
            if portal_type == ACTOR_EMPLOYEE and not flask_session.get("data_unlocked"):
                if request.is_json or request.path.startswith("/api/"):
                    from flask import jsonify
                    return jsonify(ok=False, error="Complete the security verification question first.", redirect="/access"), 403
                return redirect(url_for("dlp.access_gate"))
            if required_permission and required_permission not in g.permissions:
                record_audit(
                    event_type="UNAUTHORIZED_ENDPOINT_ACCESS",
                    actor_type=g.actor_type,
                    actor_code=g.actor_code,
                    actor_role=g.actor_role,
                    session_code=g.db_session.session_code if g.db_session else "",
                    resource_ref=request.path,
                    action_details=f"Denied missing permission '{required_permission}'",
                    security_decision="BLOCK",
                )
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def create_password_reset_token(email: str) -> str | None:
    cust = Customer.query.filter_by(email=email.strip().lower()).first()
    if not cust:
        return None
    token = generate_code("RST", 12)
    cust.reset_token = token
    cust.reset_token_expires = utcnow() + timedelta(minutes=30)
    db.session.commit()
    return token


def reset_password_with_token(token: str, new_password: str) -> bool:
    if len(new_password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    cust = Customer.query.filter_by(reset_token=token.strip()).first()
    if not cust or not cust.reset_token_expires or cust.reset_token_expires < utcnow():
        return False
    cust.password_hash = hash_password(new_password)
    cust.reset_token = None
    cust.reset_token_expires = None
    cust.failed_login_count = 0
    cust.account_status = "ACTIVE"
    cust.locked_until = None
    record_audit(
        event_type="PASSWORD_RESET",
        actor_type=ACTOR_CUSTOMER,
        actor_code=cust.customer_code,
        actor_role="CUSTOMER",
        action_details="Customer password reset via demonstration token.",
        security_decision="ALLOW",
        commit=False,
    )
    db.session.commit()
    return True
