"""Administrator Security Control Panel, User/Department/Ticket/Dataset Management & Centralized Alerts."""
from datetime import datetime
import csv
import io
from flask import Blueprint, Response, current_app, flash, g, redirect, render_template, request, url_for
from app.constants import (
    ACTOR_ADMIN,
    ALERT_CATEGORIES,
    DECISION_BLOCK,
    DEPARTMENTS,
    TICKET_STATUSES,
)
from app.extensions import db
from app.models import (
    ApplicationFirewallEvent,
    ApprovalRequest,
    AuditLog,
    BehaviouralAnomaly,
    Customer,
    Document,
    Employee,
    EmployeeDataset,
    FirewallPolicy,
    HoneyToken,
    HoneyTokenEvent,
    KeystrokeSample,
    LoginEvent,
    PromptInjectionFinding,
    RiskAssessment,
    Role,
    SecurityAlert,
    Session as DBSession,
    SupportRequest,
    SystemSetting,
)
from app.services.audit_logger import record_audit
from app.services.authentication import find_department_employee, register_customer, require_portal
from app.services.dataset_service import ensure_department_datasets, save_new_dataset
from app.services.honeytoken_dlp import load_honeytokens, load_locks, release_incident_lock, save_locks
from app.services.notification_service import create_notification
from app.services.scenario_simulator import SCENARIO_CATALOG, run_scenario
from app.services.security_agent import security_agent
from app.utils import generate_code, hash_password, safe_json_loads, utcnow

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.route("/dashboard")
@require_portal(ACTOR_ADMIN, "manage_policies")
def dashboard():
    stats = {
        "total_customers": Customer.query.count(),
        "total_employees": Employee.query.count(),
        "open_tickets": SupportRequest.query.filter(SupportRequest.status.in_(["OPEN", "IN_PROGRESS"])).count(),
        "total_datasets": EmployeeDataset.query.count(),
        "open_alerts": SecurityAlert.query.filter_by(status="OPEN").count(),
        "total_alerts": SecurityAlert.query.count(),
        "total_blocked": ApplicationFirewallEvent.query.filter_by(decision=DECISION_BLOCK).count(),
        "pending_approvals": ApprovalRequest.query.filter_by(status="PENDING").count(),
    }

    recent_alerts = (
        SecurityAlert.query.order_by(SecurityAlert.created_at.desc(), SecurityAlert.id.desc())
        .limit(8)
        .all()
    )
    recent_tickets = (
        SupportRequest.query.order_by(SupportRequest.created_at.desc(), SupportRequest.id.desc())
        .limit(6)
        .all()
    )
    # Actual authentication sessions (exclude synthetic simulator runs)
    recent_sessions = (
        DBSession.query.filter_by(is_synthetic=False)
        .order_by(DBSession.started_at.desc(), DBSession.id.desc())
        .limit(12)
        .all()
    )
    # Department staffing & workload matrix
    dept_summary = []
    for dept in DEPARTMENTS:
        dept_cust_ids = [c.id for c in Customer.query.filter_by(department=dept).all()]
        open_dept_tickets = (
            SupportRequest.query.filter(
                SupportRequest.customer_id.in_(dept_cust_ids),
                SupportRequest.status.in_(["OPEN", "IN_PROGRESS"]),
            ).count()
            if dept_cust_ids
            else 0
        )
        dept_summary.append({
            "department": dept,
            "employees": Employee.query.filter_by(department=dept, account_status="ACTIVE").count(),
            "customers": len(dept_cust_ids),
            "open_tickets": open_dept_tickets,
            "datasets": EmployeeDataset.query.filter_by(department=dept).count(),
        })

    return render_template(
        "admin/dashboard.html",
        stats=stats,
        recent_alerts=recent_alerts,
        recent_tickets=recent_tickets,
        recent_sessions=recent_sessions,
        dept_summary=dept_summary,
    )


@admin_bp.route("/export-operations-csv")
@require_portal(ACTOR_ADMIN, "manage_policies")
def export_operations_csv():
    """Export unified Admin Security & Operations summary as an Excel-ready CSV report."""
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(["Section", "Code", "Department / Category", "User / Subject", "Timestamp", "Severity / Status", "Details"])

    for a in SecurityAlert.query.order_by(SecurityAlert.created_at.desc()).limit(100).all():
        writer.writerow([
            "SECURITY_ALERT",
            a.alert_code,
            a.category or a.alert_type,
            a.affected_user or a.actor_code,
            a.created_at.strftime("%Y-%m-%d %H:%M:%S") if a.created_at else "",
            f"{a.severity} / {a.status}",
            a.description,
        ])
    for t in SupportRequest.query.order_by(SupportRequest.created_at.desc()).limit(100).all():
        cust_label = f"{t.customer.full_name} ({t.customer.department})" if t.customer else "Unknown"
        writer.writerow([
            "SUPPORT_TICKET",
            t.ticket_code,
            t.category,
            f"{cust_label} - {t.subject}",
            t.created_at.strftime("%Y-%m-%d %H:%M:%S") if t.created_at else "",
            t.status,
            t.resolution_notes or t.message,
        ])
    for s in DBSession.query.filter_by(is_synthetic=False).order_by(DBSession.started_at.desc()).limit(100).all():
        out_str = s.ended_at.strftime("%Y-%m-%d %H:%M:%S") if s.ended_at else "Active"
        writer.writerow([
            "AUTH_SESSION",
            s.session_code,
            s.actor_type,
            s.actor_code,
            s.started_at.strftime("%Y-%m-%d %H:%M:%S") if s.started_at else "",
            "ACTIVE" if s.is_active else "SIGNED_OUT",
            f"Logout: {out_str} | Device: {s.device_id} ({s.location})",
        ])

    payload = ("\ufeff" + buf.getvalue()).encode("utf-8")
    record_audit(
        event_type="ADMIN_OPERATIONS_CSV_EXPORTED",
        actor_type=ACTOR_ADMIN,
        actor_code=g.actor_code,
        actor_role=g.actor_role,
        resource_ref="ADMIN_OPS_REPORT",
        action_details="Exported executive operations & security summary CSV.",
        security_decision="ALLOW",
    )
    return Response(
        payload,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="datashield_admin_operations_report.csv"'},
    )


@admin_bp.route("/alerts", methods=["GET", "POST"])
@require_portal(ACTOR_ADMIN, "review_security_alerts")
def alerts():
    """Centralized Security Alerts Dashboard integrating Prompt Injection, Honey Token, Firewall & User Behaviour."""
    if request.method == "POST":
        action = (request.form.get("action") or "").strip().lower()

        if action == "unlock_dlp":
            email = (request.form.get("unlock_email") or "").strip().lower()
            code = (request.form.get("unlock_code") or "").strip().upper()
            ok, msg = release_incident_lock(email, code)
            flash(msg, "success" if ok else "danger")
            return redirect(url_for("admin.alerts"))

        alert_id = int(request.form.get("alert_id"))
        alert_obj = SecurityAlert.query.get_or_404(alert_id)
        notes = (request.form.get("review_notes") or "").strip()

        if action == "mark_reviewed":
            alert_obj.status = "REVIEWED"
            alert_obj.reviewer_code = g.actor_code
            alert_obj.reviewed_at = utcnow()
            if notes:
                alert_obj.review_notes = notes[:255]
            record_audit(
                event_type="ALERT_MARKED_REVIEWED",
                actor_type=ACTOR_ADMIN,
                actor_code=g.actor_code,
                actor_role=g.actor_role,
                resource_ref=alert_obj.alert_code,
                action_details=f"Marked alert {alert_obj.alert_code} ({alert_obj.category}) as REVIEWED.",
                security_decision="ALLOW",
                commit=False,
            )
            db.session.commit()
            flash(f"Alert {alert_obj.alert_code} marked as REVIEWED.", "info")
        elif action == "mark_resolved":
            alert_obj.status = "RESOLVED"
            alert_obj.reviewer_code = g.actor_code
            if not alert_obj.reviewed_at:
                alert_obj.reviewed_at = utcnow()
            alert_obj.resolved_at = utcnow()
            if notes:
                alert_obj.review_notes = notes[:255]
            record_audit(
                event_type="ALERT_MARKED_RESOLVED",
                actor_type=ACTOR_ADMIN,
                actor_code=g.actor_code,
                actor_role=g.actor_role,
                resource_ref=alert_obj.alert_code,
                action_details=f"Marked alert {alert_obj.alert_code} ({alert_obj.category}) as RESOLVED.",
                security_decision="ALLOW",
                commit=False,
            )
            db.session.commit()
            flash(f"Alert {alert_obj.alert_code} marked as RESOLVED.", "success")
        elif alert_obj.risk_assessment_id:
            risk_obj = RiskAssessment.query.get_or_404(alert_obj.risk_assessment_id)
            try:
                security_agent.record_analyst_override(
                    risk_assessment=risk_obj,
                    analyst_code=g.actor_code,
                    analyst_role=g.actor_role,
                    analyst_decision=request.form.get("analyst_decision", risk_obj.recommended_action),
                    override_reason=request.form.get("override_reason", ""),
                    notes=notes,
                    alert_id=alert_obj.id,
                )
                flash(f"Review recorded for {risk_obj.assessment_code}.", "success")
            except Exception as exc:
                flash(str(exc), "danger")
        return redirect(url_for("admin.alerts"))

    category_f = (request.args.get("category") or "").strip()
    severity_f = (request.args.get("severity") or "").strip().upper()
    date_f = (request.args.get("date") or "").strip()
    status_f = (request.args.get("status") or "").strip().upper()

    query = SecurityAlert.query
    if category_f in ALERT_CATEGORIES:
        query = query.filter(SecurityAlert.category == category_f)
    if severity_f in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        query = query.filter(SecurityAlert.severity == severity_f)
    if status_f in {"OPEN", "REVIEWED", "RESOLVED"}:
        query = query.filter(SecurityAlert.status == status_f)
    if date_f:
        try:
            d_start = datetime.strptime(date_f, "%Y-%m-%d")
            d_end = datetime(d_start.year, d_start.month, d_start.day, 23, 59, 59)
            query = query.filter(SecurityAlert.created_at >= d_start, SecurityAlert.created_at <= d_end)
        except ValueError:
            pass

    all_alerts = query.order_by(SecurityAlert.created_at.desc(), SecurityAlert.id.desc()).limit(200).all()
    counts = {
        cat: SecurityAlert.query.filter_by(category=cat, status="OPEN").count()
        for cat in ALERT_CATEGORIES
    }
    return render_template(
        "admin/alerts.html",
        alerts=all_alerts,
        categories=ALERT_CATEGORIES,
        counts=counts,
        category_f=category_f,
        severity_f=severity_f,
        date_f=date_f,
        status_f=status_f,
    )


@admin_bp.route("/employees", methods=["GET", "POST"])
@require_portal(ACTOR_ADMIN, "manage_policies")
def employees():
    """Complete Employee Management: Add, View, Edit, Assign Department/Permissions, Remove."""
    if request.method == "POST":
        action = (request.form.get("action") or "").strip().lower()
        allowed_domain = current_app.config.get("ALLOWED_EMAIL_DOMAIN", "@tueh.com")

        if action == "add":
            full_name = (request.form.get("full_name") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            department = (request.form.get("department") or "Accounts").strip()
            role_id = int(request.form.get("role_id"))
            status = (request.form.get("account_status") or "ACTIVE").strip().upper()

            if not full_name or not email.endswith(allowed_domain) or len(password) < 8:
                flash(f"Provide a valid name, {allowed_domain} email, and password (min 8 chars).", "danger")
                return redirect(url_for("admin.employees"))
            if department not in DEPARTMENTS:
                flash("Select a valid department.", "danger")
                return redirect(url_for("admin.employees"))
            if Employee.query.filter_by(email=email).first():
                flash("An employee with that email already exists.", "danger")
                return redirect(url_for("admin.employees"))

            uname = email.split("@", 1)[0]
            if Employee.query.filter_by(username=uname).first():
                uname = f"{uname}_{generate_code('e', 3).lower()}"

            emp = Employee(
                employee_code=generate_code("TUEH", 4),
                full_name=full_name,
                email=email,
                username=uname,
                password_hash=hash_password(password),
                role_id=role_id,
                department=department,
                account_status=status if status in {"ACTIVE", "PENDING", "SUSPENDED"} else "ACTIVE",
                is_synthetic=False,
                created_at=utcnow(),
            )
            db.session.add(emp)
            record_audit(
                event_type="EMPLOYEE_ADDED",
                actor_type=ACTOR_ADMIN,
                actor_code=g.actor_code,
                actor_role=g.actor_role,
                resource_ref=email,
                action_details=f"Admin added employee {full_name} ({email}) to {department}.",
                security_decision="ALLOW",
                commit=False,
            )
            db.session.commit()
            flash(f"Employee {full_name} ({email}) added to {department}.", "success")
            return redirect(url_for("admin.employees"))

        emp_id = int(request.form.get("employee_id"))
        emp = Employee.query.get_or_404(emp_id)

        if action == "edit":
            new_name = (request.form.get("full_name") or emp.full_name).strip()
            new_email = (request.form.get("email") or emp.email).strip().lower()
            new_dept = (request.form.get("department") or emp.department).strip()
            new_role_id = int(request.form.get("role_id") or emp.role_id)
            new_status = (request.form.get("account_status") or emp.account_status).strip().upper()
            new_pw = request.form.get("new_password") or ""

            if not new_email.endswith(allowed_domain):
                flash(f"Employee email must end with {allowed_domain}.", "danger")
                return redirect(url_for("admin.employees"))
            dup = Employee.query.filter(Employee.email == new_email, Employee.id != emp.id).first()
            if dup:
                flash("Another employee already uses that email.", "danger")
                return redirect(url_for("admin.employees"))
            if new_dept not in DEPARTMENTS:
                flash("Invalid department.", "danger")
                return redirect(url_for("admin.employees"))

            emp.full_name = new_name
            emp.email = new_email
            emp.department = new_dept
            emp.role_id = new_role_id
            emp.account_status = new_status if new_status in {"ACTIVE", "PENDING", "SUSPENDED", "LOCKED"} else emp.account_status
            if emp.account_status == "ACTIVE":
                emp.failed_login_count = 0
                emp.locked_until = None
                locks = load_locks()
                if emp.email.lower() in locks:
                    locks.pop(emp.email.lower(), None)
                    save_locks(locks)
            if new_pw:
                emp.password_hash = hash_password(new_pw)

            record_audit(
                event_type="EMPLOYEE_UPDATED",
                actor_type=ACTOR_ADMIN,
                actor_code=g.actor_code,
                actor_role=g.actor_role,
                resource_ref=emp.employee_code,
                action_details=f"Admin updated {emp.employee_code}: dept={new_dept}, status={emp.account_status}.",
                security_decision="ALLOW",
                commit=False,
            )
            db.session.commit()
            flash(f"Updated employee {emp.full_name}.", "success")

        elif action == "remove":
            # Reassign customers in this department before removing
            fallback = Employee.query.filter(Employee.department == emp.department, Employee.id != emp.id, Employee.account_status == "ACTIVE").first()
            Customer.query.filter_by(assigned_employee_id=emp.id).update({"assigned_employee_id": fallback.id if fallback else None})
            code = emp.employee_code
            email = emp.email
            db.session.delete(emp)
            record_audit(
                event_type="EMPLOYEE_REMOVED",
                actor_type=ACTOR_ADMIN,
                actor_code=g.actor_code,
                actor_role=g.actor_role,
                resource_ref=code,
                action_details=f"Admin removed employee {code} ({email}).",
                security_decision="ALLOW",
                commit=False,
            )
            db.session.commit()
            flash(f"Removed employee {code} ({email}).", "warning")

        elif action == "unlock":
            emp.account_status = "ACTIVE"
            emp.failed_login_count = 0
            emp.locked_until = None
            locks = load_locks()
            if emp.email.lower() in locks:
                locks.pop(emp.email.lower(), None)
                save_locks(locks)
            db.session.commit()
            flash(f"Employee {emp.email} unlocked and activated.", "success")

        return redirect(url_for("admin.employees"))

    dept_filter = (request.args.get("department") or "").strip()
    search_q = (request.args.get("q") or "").strip()
    q = Employee.query
    if dept_filter in DEPARTMENTS:
        q = q.filter_by(department=dept_filter)
    if search_q:
        like = f"%{search_q}%"
        q = q.filter(
            (Employee.full_name.ilike(like))
            | (Employee.email.ilike(like))
            | (Employee.employee_code.ilike(like))
        )
    emps = q.order_by(Employee.id.asc()).all()
    roles = Role.query.filter_by(portal_type="EMPLOYEE").order_by(Role.hierarchy_level.asc()).all()

    # Latest real login/logout per employee
    emp_sessions = {}
    for s in DBSession.query.filter_by(actor_type="EMPLOYEE", is_synthetic=False).order_by(DBSession.started_at.desc()).all():
        emp_sessions.setdefault(s.actor_code, s)

    return render_template(
        "admin/employees.html",
        employees=emps,
        roles=roles,
        departments=DEPARTMENTS,
        dept_filter=dept_filter,
        search_q=search_q,
        emp_sessions=emp_sessions,
    )


@admin_bp.route("/customers", methods=["GET", "POST"])
@require_portal(ACTOR_ADMIN, "manage_policies")
def customers():
    """Complete Customer Management: Add, View, Edit, Remove, View Accounts & Tickets, Department Assignment."""
    if request.method == "POST":
        action = (request.form.get("action") or "").strip().lower()

        if action == "add":
            try:
                cust = register_customer(
                    full_name=request.form.get("full_name", ""),
                    email=request.form.get("email", ""),
                    username=request.form.get("username", ""),
                    password=request.form.get("password", ""),
                    phone=request.form.get("phone", ""),
                    address=request.form.get("address", ""),
                    bank_name=request.form.get("bank_name", "DataShield Bank"),
                    account_year=request.form.get("account_year", 2026),
                    department=request.form.get("department", "Accounts"),
                    account_type=request.form.get("account_type", "SAVINGS"),
                    initial_deposit=float(request.form.get("initial_deposit") or 25000.0),
                )
                flash(f"Customer {cust.full_name} ({cust.customer_code}) added and assigned to {cust.department}.", "success")
            except Exception as exc:
                flash(str(exc), "danger")
            return redirect(url_for("admin.customers"))

        cust_id = int(request.form.get("customer_id"))
        cust = Customer.query.get_or_404(cust_id)

        if action == "edit":
            new_dept = (request.form.get("department") or cust.department).strip()
            if new_dept not in DEPARTMENTS:
                flash("Invalid department selected.", "danger")
                return redirect(url_for("admin.customers"))

            cust.full_name = (request.form.get("full_name") or cust.full_name).strip()
            cust.bank_name = (request.form.get("bank_name") or cust.bank_name).strip()
            try:
                cust.account_year = int(request.form.get("account_year") or cust.account_year)
            except ValueError:
                pass
            cust.phone = (request.form.get("phone") or "").strip()
            cust.address = (request.form.get("address") or "").strip()
            cust.account_status = (request.form.get("account_status") or cust.account_status).strip().upper()
            if cust.account_status == "ACTIVE":
                cust.failed_login_count = 0
                cust.locked_until = None

            emp_id_raw = (request.form.get("assigned_employee_id") or "").strip()
            if new_dept != cust.department and not emp_id_raw:
                auto_emp = find_department_employee(new_dept)
                cust.assigned_employee_id = auto_emp.id if auto_emp else None
            elif emp_id_raw == "auto":
                auto_emp = find_department_employee(new_dept)
                cust.assigned_employee_id = auto_emp.id if auto_emp else None
            elif emp_id_raw.isdigit():
                chosen_emp = db.session.get(Employee, int(emp_id_raw))
                if chosen_emp and chosen_emp.department == new_dept:
                    cust.assigned_employee_id = chosen_emp.id
                else:
                    auto_emp = find_department_employee(new_dept)
                    cust.assigned_employee_id = auto_emp.id if auto_emp else None
            cust.department = new_dept

            record_audit(
                event_type="CUSTOMER_UPDATED",
                actor_type=ACTOR_ADMIN,
                actor_code=g.actor_code,
                actor_role=g.actor_role,
                resource_ref=cust.customer_code,
                action_details=f"Admin updated customer {cust.customer_code} (dept={cust.department}, status={cust.account_status}).",
                security_decision="ALLOW",
                commit=False,
            )
            db.session.commit()
            flash(f"Customer {cust.full_name} updated.", "success")

        elif action == "remove":
            code = cust.customer_code
            db.session.delete(cust)
            record_audit(
                event_type="CUSTOMER_REMOVED",
                actor_type=ACTOR_ADMIN,
                actor_code=g.actor_code,
                actor_role=g.actor_role,
                resource_ref=code,
                action_details=f"Admin removed customer {code}.",
                security_decision="ALLOW",
                commit=False,
            )
            db.session.commit()
            flash(f"Customer {code} removed.", "warning")

        return redirect(url_for("admin.customers"))

    dept_filter = (request.args.get("department") or "").strip()
    search_q = (request.args.get("q") or "").strip()
    q = Customer.query
    if dept_filter in DEPARTMENTS:
        q = q.filter_by(department=dept_filter)
    if search_q:
        like = f"%{search_q}%"
        q = q.filter(
            (Customer.full_name.ilike(like))
            | (Customer.customer_code.ilike(like))
            | (Customer.email.ilike(like))
            | (Customer.bank_name.ilike(like))
        )
    custs = q.order_by(Customer.id.asc()).all()
    all_emps = Employee.query.filter_by(account_status="ACTIVE").order_by(Employee.department.asc(), Employee.full_name.asc()).all()

    cust_sessions = {}
    for s in DBSession.query.filter_by(actor_type="CUSTOMER", is_synthetic=False).order_by(DBSession.started_at.desc()).all():
        cust_sessions.setdefault(s.actor_code, s)

    return render_template(
        "admin/customers.html",
        customers=custs,
        employees=all_emps,
        departments=DEPARTMENTS,
        dept_filter=dept_filter,
        search_q=search_q,
        cust_sessions=cust_sessions,
    )


@admin_bp.route("/tickets", methods=["GET", "POST"])
@require_portal(ACTOR_ADMIN, "manage_policies")
def tickets():
    """Synchronized Customer Support Tickets Management."""
    if request.method == "POST":
        ticket_id = int(request.form.get("ticket_id"))
        ticket = SupportRequest.query.get_or_404(ticket_id)
        new_status = (request.form.get("status") or ticket.status).strip().upper()
        notes = (request.form.get("resolution_notes") or "").strip()

        if new_status in TICKET_STATUSES:
            ticket.status = new_status
        ticket.resolution_notes = notes[:1000]
        ticket.updated_at = utcnow()

        if ticket.customer:
            create_notification(
                recipient_type="CUSTOMER",
                recipient_code=ticket.customer.customer_code,
                category="SUPPORT_TICKET",
                severity="INFO",
                title=f"Ticket {ticket.ticket_code} Updated: {ticket.status}",
                message=f"Status updated to {ticket.status}." + (f" Note: {notes}" if notes else ""),
                related_ref=ticket.ticket_code,
            )

        record_audit(
            event_type="TICKET_STATUS_UPDATED",
            actor_type=ACTOR_ADMIN,
            actor_code=g.actor_code,
            actor_role=g.actor_role,
            resource_ref=ticket.ticket_code,
            action_details=f"Admin updated ticket {ticket.ticket_code} to {ticket.status}.",
            security_decision="ALLOW",
            commit=False,
        )
        db.session.commit()
        flash(f"Ticket {ticket.ticket_code} updated to {ticket.status}.", "success")
        return redirect(url_for("admin.tickets"))

    status_f = (request.args.get("status") or "").strip().upper()
    q = SupportRequest.query
    if status_f in TICKET_STATUSES:
        q = q.filter_by(status=status_f)
    all_tickets = q.order_by(SupportRequest.created_at.desc(), SupportRequest.id.desc()).all()
    return render_template("admin/tickets.html", tickets=all_tickets, statuses=TICKET_STATUSES, status_f=status_f)


@admin_bp.route("/datasets", methods=["GET", "POST"])
@require_portal(ACTOR_ADMIN, "manage_policies")
def datasets():
    """Manage Department CSV Datasets and Honeytoken Registry."""
    ensure_department_datasets()
    if request.method == "POST":
        action = (request.form.get("action") or "add").strip().lower()
        if action == "add":
            try:
                ds = save_new_dataset(
                    title=request.form.get("title", ""),
                    department=request.form.get("department", "Finance"),
                    description=request.form.get("description", ""),
                    csv_text=request.form.get("csv_text", ""),
                    created_by=g.actor_code,
                )
                flash(f"Dataset '{ds.title}' ({ds.dataset_code}) created for {ds.department}.", "success")
            except Exception as exc:
                flash(str(exc), "danger")
        elif action == "delete":
            ds_id = int(request.form.get("dataset_id"))
            ds = EmployeeDataset.query.get_or_404(ds_id)
            db.session.delete(ds)
            db.session.commit()
            flash(f"Dataset {ds.dataset_code} removed.", "warning")
        return redirect(url_for("admin.datasets"))

    dept_f = (request.args.get("department") or "").strip()
    q = EmployeeDataset.query
    if dept_f in DEPARTMENTS:
        q = q.filter_by(department=dept_f)
    items = q.order_by(EmployeeDataset.department.asc(), EmployeeDataset.id.asc()).all()
    ht_reg = load_honeytokens()
    db_tokens = HoneyToken.query.all()
    return render_template(
        "admin/datasets.html",
        datasets=items,
        departments=DEPARTMENTS,
        dept_filter=dept_f,
        honeytokens=db_tokens,
        registry_placements=ht_reg.get("placements", []),
    )


@admin_bp.route("/policies", methods=["GET", "POST"])
@require_portal(ACTOR_ADMIN, "manage_policies")
def policies():
    if request.method == "POST":
        pid = int(request.form.get("policy_id"))
        pol = FirewallPolicy.query.get_or_404(pid)
        pol.enabled = request.form.get("enabled") == "1"
        pol.priority = max(1, int(request.form.get("priority", pol.priority)))
        pol.action = request.form.get("action", pol.action)
        max_rec = request.form.get("max_record_count", "").strip()
        pol.max_record_count = int(max_rec) if max_rec.isdigit() else None
        pol.version += 1
        pol.updated_at = utcnow()
        record_audit(
            event_type="POLICY_UPDATED",
            actor_type=ACTOR_ADMIN,
            actor_code=g.actor_code,
            actor_role=g.actor_role,
            resource_ref=pol.policy_code,
            action_details=f"Updated {pol.policy_code}: enabled={pol.enabled}, action={pol.action}, v{pol.version}",
            security_decision="ALLOW",
            commit=False,
        )
        db.session.commit()
        flash(f"Updated {pol.policy_code} (v{pol.version}).", "success")
        return redirect(url_for("admin.policies"))

    all_pols = FirewallPolicy.query.order_by(FirewallPolicy.policy_number.asc()).all()
    ks_samples = KeystrokeSample.query.order_by(KeystrokeSample.timestamp.desc()).limit(15).all()
    return render_template("admin/policies.html", policies=all_pols, ks_samples=ks_samples)


# Compatibility redirects / streamlined endpoints so no internal links break
@admin_bp.route("/users", methods=["GET", "POST"])
@require_portal(ACTOR_ADMIN, "manage_policies")
def users():
    return redirect(url_for("admin.employees"))


@admin_bp.route("/behaviour", methods=["GET", "POST"])
@require_portal(ACTOR_ADMIN, "manage_policies")
def behaviour():
    if request.method == "POST":
        sample_id = int(request.form.get("sample_id"))
        sample = KeystrokeSample.query.get_or_404(sample_id)
        sample.excluded_by_analyst = request.form.get("exclude") == "1"
        sample.exclusion_reason = (request.form.get("exclusion_reason") or "Excluded by admin").strip()
        db.session.commit()
        flash(f"Updated keystroke sample {sample.sample_code}.", "info")
        return redirect(url_for("admin.policies"))
    return redirect(url_for("admin.alerts"))


@admin_bp.route("/risks")
@require_portal(ACTOR_ADMIN, "manage_policies")
def risks():
    assessments = RiskAssessment.query.order_by(RiskAssessment.timestamp.desc()).limit(30).all()
    parsed = [{"obj": r, "structured": safe_json_loads(r.explanation_structured_json, {})} for r in assessments]
    return render_template("admin/risks.html", assessments=parsed)


@admin_bp.route("/audit")
@require_portal(ACTOR_ADMIN, "manage_policies")
def audit():
    q = (request.args.get("q") or "").strip()
    dec = (request.args.get("decision") or "").strip()
    page = max(1, int(request.args.get("page", 1)))
    query = AuditLog.query
    if q:
        like = f"%{q}%"
        query = query.filter(
            (AuditLog.event_id.ilike(like))
            | (AuditLog.actor_code.ilike(like))
            | (AuditLog.event_type.ilike(like))
            | (AuditLog.action_details.ilike(like))
        )
    if dec:
        query = query.filter(AuditLog.security_decision == dec)
    pagination = query.order_by(AuditLog.timestamp.desc()).paginate(page=page, per_page=25, error_out=False)
    return render_template("admin/audit.html", pagination=pagination, q=q, decision=dec)


@admin_bp.route("/settings", methods=["GET", "POST"])
@require_portal(ACTOR_ADMIN, "manage_policies")
def settings():
    if request.method == "POST":
        for s in SystemSetting.query.all():
            new_val = request.form.get(f"setting_{s.key}")
            if new_val is not None and new_val.strip() != "":
                s.value = new_val.strip()
                s.updated_by = g.actor_code
                s.updated_at = utcnow()
        db.session.commit()
        flash("Configuration settings saved.", "success")
        return redirect(url_for("admin.settings"))
    items = SystemSetting.query.order_by(SystemSetting.category.asc(), SystemSetting.key.asc()).all()
    return render_template("admin/settings.html", settings=items)


@admin_bp.route("/simulator", methods=["GET", "POST"])
@require_portal(ACTOR_ADMIN, "manage_policies")
def simulator():
    sim_results = []
    if request.method == "POST":
        mode = request.form.get("mode", "single")
        if mode == "all":
            for sid, *_ in SCENARIO_CATALOG:
                sim_results.append(run_scenario(sid))
            flash(f"Executed all {len(sim_results)} security scenarios.", "success")
        else:
            sid = int(request.form.get("scenario_id", 1))
            sim_results.append(run_scenario(sid))
            flash(f"Scenario {sid} executed.", "info")
    return render_template("admin/simulator.html", catalog=SCENARIO_CATALOG, results=sim_results)
