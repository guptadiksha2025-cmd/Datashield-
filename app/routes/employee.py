"""Employee Banking Portal Routes."""
from flask import Blueprint, Response, abort, flash, g, jsonify, redirect, render_template, request, url_for
from sqlalchemy import or_
from app.constants import ACTOR_EMPLOYEE, DOCUMENT_CATEGORIES, SENS_CONFIDENTIAL, SENS_HIGHLY_SENSITIVE
from app.extensions import db
from app.models.audit import AIConversation, ApprovalRequest, AuditLog, Notification
from app.models.customer import Customer
from app.models.document import Document, DocumentExtraction
from app.models.keystroke import KeystrokeBaseline, KeystrokeSample
from app.models.resource import EmployeeDataset
from app.models.risk import RiskAssessment
from app.models.security import PromptInjectionFinding, SecurityAlert, SecurityScan, SensitivityFinding
from app.services.access_monitor import check_and_trigger_honey_token
from app.services.authentication import require_portal
from app.services.dataset_service import datasets_dir, get_datasets_for_department, read_dataset_csv
from app.services.export_protection import request_protected_export
from app.services.keystroke_analysis import evaluate_and_record_keystroke_sample, extract_keystroke_features
from app.services.security_agent import security_agent
from app.utils import safe_json_loads

employee_bp = Blueprint("employee", __name__, url_prefix="/employee")


@employee_bp.route("/dashboard")
@require_portal(ACTOR_EMPLOYEE, "view_customer_documents")
def dashboard():
    emp = g.current_actor
    q = (request.args.get("q") or "").strip()
    status_filter = (request.args.get("status") or "").strip()

    doc_query = Document.query
    if q:
        like = f"%{q}%"
        doc_query = doc_query.filter(
            (Document.document_code.ilike(like))
            | (Document.original_filename.ilike(like))
            | (Document.category.ilike(like))
        )
    if status_filter:
        doc_query = doc_query.filter(Document.scan_status == status_filter)

    docs = doc_query.order_by(Document.created_at.desc()).limit(30).all()
    customers = (
        Customer.query.filter(
            or_(Customer.department == emp.department, Customer.assigned_employee_id == emp.id)
        )
        .order_by(Customer.id.asc())
        .all()
    )
    datasets = get_datasets_for_department(emp.department)
    alerts = SecurityAlert.query.filter_by(status="OPEN").order_by(SecurityAlert.created_at.desc()).limit(6).all()
    notifs = (
        Notification.query.filter_by(recipient_type=ACTOR_EMPLOYEE, recipient_code=emp.employee_code)
        .order_by(Notification.created_at.desc())
        .limit(6)
        .all()
    )
    approvals = (
        ApprovalRequest.query.filter_by(requester_code=emp.employee_code)
        .order_by(ApprovalRequest.created_at.desc())
        .limit(6)
        .all()
    )
    recent_history = (
        AuditLog.query.filter_by(actor_code=emp.employee_code)
        .order_by(AuditLog.timestamp.desc())
        .limit(8)
        .all()
    )

    return render_template(
        "employee/dashboard.html",
        employee=emp,
        documents=docs,
        customers=customers,
        datasets=datasets,
        categories=DOCUMENT_CATEGORIES,
        alerts=alerts,
        notifications=notifs,
        approvals=approvals,
        recent_history=recent_history,
        q=q,
        status_filter=status_filter,
    )


@employee_bp.route("/customers")
@require_portal(ACTOR_EMPLOYEE, "search_customers")
def customers():
    emp = g.current_actor
    q = (request.args.get("q") or "").strip()
    honey_alert = None

    # Check if employee searched a monitored honey-token identifier
    if q in {"ACCT_DECOY_999900001", "DOC_DECOY_MERGER_2026", "svc_settlement_legacy_vault"}:
        check_and_trigger_honey_token(
            decoy_identifier=q,
            actor_type=ACTOR_EMPLOYEE,
            actor_code=emp.employee_code,
            session_id=g.db_session.id if g.db_session else None,
            device_id=g.db_session.device_id if g.db_session else "web",
            location=g.db_session.location if g.db_session else "HQ",
            access_context="Customer search query matched decoy honey-token identifier.",
        )
        db.session.commit()
        honey_alert = "Security notice: Your search matched a monitored synthetic decoy identifier and was logged for review."

    security_agent.evaluate_request(
        actor_type=ACTOR_EMPLOYEE,
        actor_code=emp.employee_code,
        actor_role=g.actor_role,
        user_permissions=g.permissions,
        required_permission="search_customers",
        session_obj=g.db_session,
        endpoint="/employee/customers",
        method="GET",
        resource_type="CUSTOMER_DIRECTORY",
        resource_ref=q or "ALL_CUSTOMERS",
        resource_sensitivity=SENS_CONFIDENTIAL,
        operation="SEARCH",
        record_count=10 if not q else 2,
        honey_token_triggered=bool(honey_alert),
    )

    query = Customer.query.filter(
        or_(Customer.department == emp.department, Customer.assigned_employee_id == emp.id)
    )
    if q:
        like = f"%{q}%"
        query = query.filter(
            (Customer.full_name.ilike(like))
            | (Customer.customer_code.ilike(like))
            | (Customer.email.ilike(like))
            | (Customer.bank_name.ilike(like))
        )
    results = query.order_by(Customer.id.asc()).all()
    return render_template("employee/customers.html", employee=emp, customers=results, q=q, honey_alert=honey_alert)


@employee_bp.route("/datasets")
@require_portal(ACTOR_EMPLOYEE, "view_customer_documents")
def datasets():
    emp = g.current_actor
    items = get_datasets_for_department(emp.department)
    return render_template("employee/datasets.html", employee=emp, datasets=items)


@employee_bp.route("/datasets/<dataset_code>")
@require_portal(ACTOR_EMPLOYEE, "view_customer_documents")
def dataset_view(dataset_code: str):
    emp = g.current_actor
    ds = EmployeeDataset.query.filter_by(dataset_code=dataset_code).first_or_404()
    if ds.department != emp.department:
        abort(403)
    columns, rows = read_dataset_csv(ds)
    return render_template(
        "employee/dataset_view.html",
        employee=emp,
        dataset=ds,
        columns=columns,
        rows=rows,
    )


@employee_bp.route("/datasets/<dataset_code>/download")
@require_portal(ACTOR_EMPLOYEE, "view_customer_documents")
def dataset_download(dataset_code: str):
    emp = g.current_actor
    ds = EmployeeDataset.query.filter_by(dataset_code=dataset_code).first_or_404()
    if ds.department != emp.department:
        abort(403)
    csv_path = datasets_dir() / ds.filename
    if not csv_path.exists():
        get_datasets_for_department(emp.department)
    csv_text = csv_path.read_text(encoding="utf-8")
    # UTF-8 BOM ensures Excel opens columns and unicode cleanly
    payload = ("\ufeff" + csv_text).encode("utf-8")
    safe_name = f"{ds.department.lower().replace(' ', '_')}_{ds.filename}"
    return Response(
        payload,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


@employee_bp.route("/documents/<doc_code>")
@require_portal(ACTOR_EMPLOYEE, "view_customer_documents")
def document_detail(doc_code: str):
    emp = g.current_actor
    doc = Document.query.filter_by(document_code=doc_code).first_or_404()

    ev = security_agent.evaluate_request(
        actor_type=ACTOR_EMPLOYEE,
        actor_code=emp.employee_code,
        actor_role=g.actor_role,
        user_permissions=g.permissions,
        required_permission="view_customer_documents",
        session_obj=g.db_session,
        endpoint=f"/employee/documents/{doc_code}",
        method="GET",
        resource_id=doc.resource_id,
        resource_type="DOCUMENT",
        resource_ref=doc.document_code,
        resource_sensitivity=doc.sensitivity_level,
        operation="VIEW",
        document_id=doc.id,
        document_scan_status=doc.scan_status,
    )
    if ev["decision"] == "BLOCK":
        abort(403)

    latest_scan = SecurityScan.query.filter_by(document_id=doc.id).order_by(SecurityScan.started_at.desc()).first()
    pi_findings = PromptInjectionFinding.query.filter_by(document_id=doc.id).all()
    sens_findings = SensitivityFinding.query.filter_by(document_id=doc.id).all()
    extraction = DocumentExtraction.query.filter_by(document_id=doc.id).order_by(DocumentExtraction.created_at.desc()).first()
    hidden_indicators = safe_json_loads(extraction.hidden_indicators_json, []) if extraction else []

    risk_rec = (
        RiskAssessment.query.filter_by(document_id=doc.id)
        .order_by(RiskAssessment.timestamp.desc())
        .first()
    )
    conv = AIConversation.query.filter_by(employee_id=emp.id, document_id=doc.id).first()

    return render_template(
        "employee/document_detail.html",
        employee=emp,
        doc=doc,
        latest_scan=latest_scan,
        pi_findings=pi_findings,
        sens_findings=sens_findings,
        extraction=extraction,
        hidden_indicators=hidden_indicators,
        risk_assessment=risk_rec,
        conversation=conv,
    )


@employee_bp.route("/exports", methods=["GET", "POST"])
@require_portal(ACTOR_EMPLOYEE, "view_customer_documents")
def exports():
    emp = g.current_actor
    if request.method == "POST":
        doc_code = (request.form.get("document_code") or "").strip()
        destination = (request.form.get("destination") or "INTERNAL_PORTAL").strip().upper()
        record_count = max(1, int(request.form.get("record_count") or 10))
        device_familiar = request.form.get("simulate_unfamiliar_device") != "1"
        is_working = request.form.get("simulate_off_hours") != "1"

        doc = Document.query.filter_by(document_code=doc_code).first() if doc_code else None
        records = [{"doc": doc.document_code, "category": doc.category, "sensitivity": doc.sensitivity_level}] if doc else [{"record": "synthetic_customer_export"}]

        res = request_protected_export(
            security_agent=security_agent,
            actor_type=ACTOR_EMPLOYEE,
            actor_code=emp.employee_code,
            actor_role=g.actor_role,
            user_permissions=g.permissions,
            session_obj=g.db_session,
            endpoint="/employee/exports",
            resource_type="DOCUMENT_EXPORT" if doc else "CUSTOMER_REPORT",
            resource_ref=doc.document_code if doc else "CUSTOMER_BATCH",
            resource_sensitivity=doc.sensitivity_level if doc else SENS_HIGHLY_SENSITIVE,
            destination=destination,
            records=records,
            record_count_override=record_count,
            document_id=doc.id if doc else None,
            document_scan_status=doc.scan_status if doc else "SCANNED",
            device_familiar=device_familiar,
            is_working_hours=is_working,
        )
        db.session.commit()
        flash(res["message"], "success" if res["allowed"] else ("warning" if res["decision"] == "REQUIRE_APPROVAL" else "danger"))
        return redirect(url_for("employee.exports"))

    docs = Document.query.order_by(Document.created_at.desc()).limit(25).all()
    my_approvals = ApprovalRequest.query.filter_by(requester_code=emp.employee_code).order_by(ApprovalRequest.created_at.desc()).all()
    return render_template("employee/exports.html", employee=emp, documents=docs, approvals=my_approvals)


@employee_bp.route("/keystroke-exercise", methods=["GET", "POST"])
@require_portal(ACTOR_EMPLOYEE, "view_customer_documents")
def keystroke_exercise():
    emp = g.current_actor
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        consent = bool(data.get("consent_given", False))
        events = data.get("events", [])
        try:
            feats = extract_keystroke_features(events)
            sample, info = evaluate_and_record_keystroke_sample(
                actor_type=ACTOR_EMPLOYEE,
                actor_code=emp.employee_code,
                session_id=g.db_session.id if g.db_session else None,
                consent_given=consent,
                features=feats,
                prompt_label=data.get("prompt_label", "Standard Banking Verification Phrase"),
                enroll_if_normal=True,
            )
            db.session.commit()
            return jsonify({"ok": True, "sample_code": sample.sample_code, "features": feats, **info})
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    baseline = KeystrokeBaseline.query.filter_by(actor_code=emp.employee_code).first()
    samples = KeystrokeSample.query.filter_by(actor_code=emp.employee_code).order_by(KeystrokeSample.timestamp.desc()).limit(10).all()
    return render_template("employee/keystroke_exercise.html", employee=emp, baseline=baseline, samples=samples)


@employee_bp.route("/notifications", methods=["GET", "POST"])
@require_portal(ACTOR_EMPLOYEE, "view_customer_documents")
def notifications():
    emp = g.current_actor
    if request.method == "POST":
        Notification.query.filter_by(recipient_type=ACTOR_EMPLOYEE, recipient_code=emp.employee_code, is_read=False).update({"is_read": True})
        db.session.commit()
        flash("Notifications marked as read.", "info")
        return redirect(url_for("employee.notifications"))
    items = Notification.query.filter_by(recipient_type=ACTOR_EMPLOYEE, recipient_code=emp.employee_code).order_by(Notification.created_at.desc()).all()
    return render_template("employee/notifications.html", employee=emp, notifications=items)
