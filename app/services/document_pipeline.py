"""
Automatic Document Processing Engine.
Triggered automatically upon document upload (customer or employee) without any manual Scan button.
Enforces fail-closed behaviour: failed/incomplete scans NEVER allow documents into AI processing.
"""
import os
import shutil
from flask import current_app
from werkzeug.utils import secure_filename
from app.constants import (
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_RESTRICT,
    DECISION_WARN,
    DOC_STATUS_ALERT,
    DOC_STATUS_APPROVED_FOR_AI,
    DOC_STATUS_BLOCKED,
    DOC_STATUS_FAILED,
    DOC_STATUS_RESTRICTED,
    DOC_STATUS_SCANNED,
    DOC_STATUS_SCANNING,
    DOC_STATUS_UPLOADED,
    INTENT_CRITICAL,
    INTENT_POTENTIALLY_MALICIOUS,
    INTENT_SUSPICIOUS,
    SENS_CONFIDENTIAL,
)
from app.extensions import db
from app.models.customer import Customer
from app.models.document import Document, DocumentExtraction
from app.models.employee import Employee
from app.models.resource import Resource
from app.models.security import (
    PromptInjectionFinding,
    SecurityAlert,
    SecurityScan,
    SensitivityFinding,
)
from app.services.audit_logger import record_audit
from app.services.document_extractor import compute_sha256, extract_document
from app.services.notification_service import create_notification, notify_admins, notify_security_employees
from app.services.prompt_injection_detector import detect_prompt_injection
from app.services.security_agent import security_agent
from app.services.sensitivity_detector import inspect_financial_sensitivity
from app.utils import generate_code, safe_json_dumps, utcnow


def ingest_and_scan_document(
    *,
    file_storage=None,
    local_file_path: str | None = None,
    original_filename: str = "",
    mime_type: str = "application/octet-stream",
    customer: Customer,
    uploaded_by_type: str,
    uploaded_by_code: str,
    uploaded_by_role: str,
    category: str,
    description: str = "",
    session_obj=None,
    is_synthetic: bool = False,
) -> Document:
    """
    Synchronously save, validate, extract, inspect, and scan a document.
    For larger files or web uploads, updates DB status transitions cleanly
    and moves blocked/failed files to quarantine.
    """
    raw_name = original_filename or (file_storage.filename if file_storage else "document.txt")
    safe_orig_name = secure_filename(raw_name) or "uploaded_document"
    ext = os.path.splitext(safe_orig_name)[1].lower().lstrip(".")
    allowed = current_app.config.get("ALLOWED_EXTENSIONS", {"pdf", "docx", "xlsx", "csv", "txt"})
    if ext not in allowed:
        raise ValueError(f"Unsupported file extension '.{ext}'. Allowed: {', '.join(sorted(allowed))}.")

    doc_code = generate_code("DOC", 10)
    stored_name = f"{doc_code}.{ext}"
    originals_dir = current_app.config["STORAGE_ORIGINALS"]
    os.makedirs(originals_dir, exist_ok=True)
    dest_path = os.path.join(originals_dir, stored_name)

    try:
        if file_storage is not None:
            file_storage.save(dest_path)
        elif local_file_path is not None:
            shutil.copy2(local_file_path, dest_path)
        else:
            raise ValueError("No file provided.")

        file_size = os.path.getsize(dest_path)
        max_bytes = current_app.config.get("MAX_CONTENT_LENGTH", 10 * 1024 * 1024)
        if file_size <= 0 or file_size > max_bytes:
            raise ValueError(f"File size ({file_size} bytes) is empty or exceeds limit ({max_bytes} bytes).")

        file_hash = compute_sha256(dest_path)
    except Exception:
        if os.path.exists(dest_path):
            os.remove(dest_path)
        raise

    # Assign an available employee reviewer if any
    reviewer = Employee.query.filter_by(account_status="ACTIVE").order_by(Employee.id.asc()).first()

    # Register protected Resource record
    res = Resource(
        resource_code=f"RES_{doc_code}",
        resource_type="DOCUMENT",
        name=f"{category}: {safe_orig_name}"[:150],
        sensitivity_level=SENS_CONFIDENTIAL,
        owner_customer_id=customer.id,
        metadata_json=safe_json_dumps({"category": category, "doc_code": doc_code}),
    )
    db.session.add(res)
    db.session.flush()

    doc = Document(
        document_code=doc_code,
        customer_id=customer.id,
        uploaded_by_type=uploaded_by_type,
        uploaded_by_code=uploaded_by_code,
        category=category,
        description=description[:500],
        original_filename=safe_orig_name[:255],
        stored_filename=stored_name,
        storage_area="originals",
        mime_type=mime_type[:100],
        file_extension=ext,
        file_size=file_size,
        file_hash=file_hash,
        sensitivity_level=SENS_CONFIDENTIAL,
        scan_status=DOC_STATUS_UPLOADED,
        security_decision="PENDING",
        processing_status="QUEUED",
        ai_eligible=False,
        assigned_employee_id=reviewer.id if reviewer else None,
        resource_id=res.id,
        is_synthetic=is_synthetic,
        created_at=utcnow(),
    )
    db.session.add(doc)
    db.session.flush()

    create_notification(
        recipient_type="CUSTOMER",
        recipient_code=customer.customer_code,
        category="DOCUMENT_UPLOADED",
        severity="INFO",
        title=f"Document Uploaded: {doc.original_filename}",
        message=f"Reference {doc.document_code} received and queued for automatic DataShield security scanning.",
        related_ref=doc.document_code,
        is_synthetic=is_synthetic,
    )
    if reviewer:
        create_notification(
            recipient_type="EMPLOYEE",
            recipient_code=reviewer.employee_code,
            category="NEW_CUSTOMER_DOCUMENT",
            severity="INFO",
            title=f"New Document Assigned: {doc.document_code}",
            message=f"Customer {customer.full_name} ({customer.customer_code}) uploaded {doc.original_filename} ({category}).",
            related_ref=doc.document_code,
            is_synthetic=is_synthetic,
        )

    db.session.commit()
    return run_automatic_document_scan(doc, uploaded_by_role=uploaded_by_role, session_obj=session_obj)


def run_automatic_document_scan(
    doc: Document,
    *,
    uploaded_by_role: str = "CUSTOMER",
    session_obj=None,
) -> Document:
    """
    Execute the complete automatic security scan pipeline on an uploaded document.
    Fail-closed: any extraction/scanning failure marks doc FAILED and blocks AI eligibility.
    """
    doc.scan_status = DOC_STATUS_SCANNING
    doc.processing_status = "SCANNING_IN_PROGRESS"
    db.session.flush()

    scan = SecurityScan(
        scan_code=generate_code("SCN", 8),
        document_id=doc.id,
        scan_version=(len(doc.scans) + 1) if doc.scans else 1,
        status="SCANNING",
        started_at=utcnow(),
    )
    db.session.add(scan)
    db.session.flush()

    storage_dir = {
        "originals": current_app.config["STORAGE_ORIGINALS"],
        "quarantine": current_app.config["STORAGE_QUARANTINE"],
        "processed": current_app.config["STORAGE_PROCESSED"],
    }.get(doc.storage_area, current_app.config["STORAGE_ORIGINALS"])
    file_path = os.path.join(storage_dir, doc.stored_filename)

    extraction_res = extract_document(file_path, doc.file_extension)
    extraction_rec = DocumentExtraction(
        document_id=doc.id,
        extraction_status=extraction_res["extraction_status"],
        page_or_sheet_count=extraction_res["page_or_sheet_count"],
        extracted_text=extraction_res["extracted_text"][:50000],
        normalized_text=extraction_res["normalized_text"][:50000],
        segments_json=safe_json_dumps(extraction_res["segments"][:300]),
        metadata_json=safe_json_dumps(extraction_res["metadata"]),
        hidden_indicators_json=safe_json_dumps(extraction_res["hidden_indicators"]),
        limitations_note=extraction_res["limitations_note"][:500],
        created_at=utcnow(),
    )
    db.session.add(extraction_rec)
    db.session.flush()

    # Fail-closed check if extraction failed
    if extraction_res["extraction_status"] == "FAILED":
        scan.status = "FAILED"
        scan.overall_decision = DECISION_BLOCK
        scan.fail_closed_triggered = True
        scan.summary = f"Scan failed (fail-closed): {extraction_res['limitations_note']}"
        scan.completed_at = utcnow()

        doc.scan_status = DOC_STATUS_FAILED
        doc.security_decision = DECISION_BLOCK
        doc.processing_status = "SCAN_FAILED_FAIL_CLOSED"
        doc.ai_eligible = False
        _move_document_area(doc, file_path, "quarantine")

        db.session.add(
            SecurityAlert(
                alert_code=generate_code("ALT", 8),
                alert_type="DOCUMENT_SCAN_FAILURE",
                severity="HIGH",
                actor_type=doc.uploaded_by_type,
                actor_code=doc.uploaded_by_code,
                document_id=doc.id,
                title=f"Document Scan Failed (Fail-Closed): {doc.document_code}",
                description=scan.summary,
                status="OPEN",
                is_synthetic=doc.is_synthetic,
                created_at=utcnow(),
            )
        )
        cust = db.session.get(Customer, doc.customer_id)
        if cust:
            create_notification(
                recipient_type="CUSTOMER",
                recipient_code=cust.customer_code,
                category="DOCUMENT_FAILED",
                severity="HIGH",
                title=f"Document Processing Failed: {doc.original_filename}",
                message=f"Security scan could not verify {doc.document_code}. AI processing is blocked (fail-closed).",
                related_ref=doc.document_code,
                is_synthetic=doc.is_synthetic,
            )
        notify_admins(
            category="DOCUMENT_SCAN_FAILURE",
            title=f"Scan Failure (Fail-Closed): {doc.document_code}",
            message=scan.summary,
            severity="HIGH",
            related_ref=doc.document_code,
            is_synthetic=doc.is_synthetic,
        )
        record_audit(
            event_type="DOCUMENT_SCAN_FAILED",
            actor_type=doc.uploaded_by_type,
            actor_code=doc.uploaded_by_code,
            actor_role=uploaded_by_role,
            resource_ref=doc.document_code,
            document_id=doc.id,
            action_details=f"Fail-closed triggered on malformed/unreadable document {doc.original_filename}",
            security_decision=DECISION_BLOCK,
            evidence_summary=scan.summary,
            processing_status="FAILED",
            is_synthetic=doc.is_synthetic,
            commit=False,
        )
        db.session.commit()
        return doc

    # Sensitivity Detection
    sens_res = inspect_financial_sensitivity(
        segments=extraction_res["segments"],
        document_category=doc.category,
    )
    doc.sensitivity_level = sens_res["highest_sensitivity"]
    if doc.resource_id:
        res_obj = db.session.get(Resource, doc.resource_id)
        if res_obj:
            res_obj.sensitivity_level = doc.sensitivity_level

    for sf in sens_res["findings"]:
        db.session.add(
            SensitivityFinding(
                scan_id=scan.id,
                document_id=doc.id,
                entity_type=sf["entity_type"],
                masked_value=sf["masked_value"],
                context_label=sf["context_label"],
                source_location=sf["source_location"][:120],
                sensitivity_level=sf["sensitivity_level"],
                is_legitimate_financial_context=sf["is_legitimate_financial_context"],
            )
        )

    # Prompt Injection & Hidden Content Detection
    pi_res = detect_prompt_injection(
        segments=extraction_res["segments"],
        normalized_text=extraction_res["normalized_text"],
        hidden_indicators=extraction_res["hidden_indicators"],
        document_category=doc.category,
    )
    for pf in pi_res["findings"]:
        db.session.add(
            PromptInjectionFinding(
                finding_code=generate_code("PIF", 8),
                scan_id=scan.id,
                document_id=doc.id,
                category=pf["category"],
                category_label=pf["category_label"],
                severity=pf["severity"],
                detection_method=pf["detection_method"],
                confidence=pf["confidence"],
                evidence_snippet=pf["evidence_snippet"],
                source_location=pf["source_location"],
                reason=pf["reason"],
                classification=pf["classification"],
            )
        )

    # Determine Security Decision & Document Status
    pi_cls = pi_res["classification"]
    if pi_cls == INTENT_CRITICAL:
        overall_dec = DECISION_BLOCK
        doc_status = DOC_STATUS_BLOCKED
        ai_eligible = False
        _move_document_area(doc, file_path, "quarantine")
    elif pi_cls == INTENT_POTENTIALLY_MALICIOUS:
        overall_dec = DECISION_BLOCK if pi_res["prompt_injection_risk"] >= 65 else DECISION_RESTRICT
        doc_status = DOC_STATUS_BLOCKED if overall_dec == DECISION_BLOCK else DOC_STATUS_RESTRICTED
        ai_eligible = False
        _move_document_area(doc, file_path, "quarantine")
    elif pi_cls == INTENT_SUSPICIOUS:
        overall_dec = DECISION_RESTRICT
        doc_status = DOC_STATUS_ALERT
        ai_eligible = False
    else:
        overall_dec = DECISION_WARN if sens_res["findings"] else DECISION_ALLOW
        doc_status = DOC_STATUS_APPROVED_FOR_AI
        ai_eligible = True
        _move_document_area(doc, file_path, "processed")

    scan.status = "COMPLETED"
    scan.prompt_injection_risk = pi_res["prompt_injection_risk"]
    scan.sensitivity_risk = sens_res["sensitivity_risk"]
    scan.context_intent_classification = pi_cls
    scan.overall_decision = overall_dec
    scan.fail_closed_triggered = False
    scan.summary = (
        f"{pi_res['intent_summary']} Sensitivity: {doc.sensitivity_level} "
        f"({len(sens_res['findings'])} financial entity findings). "
        f"Decision: {overall_dec}."
    )
    scan.completed_at = utcnow()

    doc.scan_status = doc_status
    doc.security_decision = overall_dec
    doc.processing_status = "SCAN_COMPLETED"
    doc.ai_eligible = ai_eligible

    # Trigger central risk assessment for upload/scan event
    security_agent.evaluate_request(
        actor_type=doc.uploaded_by_type,
        actor_code=doc.uploaded_by_code,
        actor_role=uploaded_by_role,
        user_permissions={"upload_documents"},
        required_permission="upload_documents",
        session_obj=session_obj,
        endpoint="/documents/upload",
        method="POST",
        resource_id=doc.resource_id,
        resource_type="DOCUMENT",
        resource_ref=doc.document_code,
        resource_sensitivity=doc.sensitivity_level,
        operation="DOCUMENT_SCAN",
        destination="INTERNAL_PORTAL",
        record_count=1,
        prompt_injection_info=pi_res,
        content_inspection_info={
            "contains_sensitive_data": bool(sens_res["findings"]),
            "entity_counts": sens_res["entity_counts"],
        },
        document_id=doc.id,
        document_scan_status=doc_status,
        is_synthetic=doc.is_synthetic,
        commit=False,
    )

    cust = db.session.get(Customer, doc.customer_id)
    if doc_status in {DOC_STATUS_BLOCKED, DOC_STATUS_RESTRICTED, DOC_STATUS_ALERT}:
        if cust:
            create_notification(
                recipient_type="CUSTOMER",
                recipient_code=cust.customer_code,
                category="DOCUMENT_RESTRICTED",
                severity="HIGH",
                title=f"Document Security Review Required: {doc.original_filename}",
                message=f"Document {doc.document_code} was flagged ({doc_status}) during automatic security inspection.",
                related_ref=doc.document_code,
                is_synthetic=doc.is_synthetic,
            )
        notify_security_employees(
            category="SUSPICIOUS_DOCUMENT",
            title=f"Suspicious Document Detected: {doc.document_code} ({doc_status})",
            message=scan.summary,
            severity="CRITICAL" if doc_status == DOC_STATUS_BLOCKED else "HIGH",
            related_ref=doc.document_code,
            is_synthetic=doc.is_synthetic,
        )
        if doc_status == DOC_STATUS_BLOCKED:
            notify_admins(
                category="CRITICAL_PROMPT_INJECTION",
                title=f"Prompt Injection Blocked: {doc.document_code}",
                message=scan.summary,
                severity="CRITICAL",
                related_ref=doc.document_code,
                is_synthetic=doc.is_synthetic,
            )
    else:
        if cust:
            create_notification(
                recipient_type="CUSTOMER",
                recipient_code=cust.customer_code,
                category="DOCUMENT_SCANNED",
                severity="INFO",
                title=f"Document Verified: {doc.original_filename}",
                message=f"Document {doc.document_code} passed automatic security scanning and is ready for employee review.",
                related_ref=doc.document_code,
                is_synthetic=doc.is_synthetic,
            )

    record_audit(
        event_type="DOCUMENT_AUTO_SCANNED",
        actor_type=doc.uploaded_by_type,
        actor_code=doc.uploaded_by_code,
        actor_role=uploaded_by_role,
        session_code=session_obj.session_code if session_obj else "",
        resource_ref=doc.document_code,
        document_id=doc.id,
        action_details=f"Auto-scan completed: status={doc_status}, decision={overall_dec}, AI_eligible={ai_eligible}",
        risk_score=pi_res["prompt_injection_risk"],
        security_decision=overall_dec,
        evidence_summary=scan.summary,
        processing_status=doc_status,
        is_synthetic=doc.is_synthetic,
        commit=False,
    )
    db.session.commit()
    return doc


def _move_document_area(doc: Document, current_path: str, target_area: str) -> None:
    target_dir = {
        "originals": current_app.config["STORAGE_ORIGINALS"],
        "quarantine": current_app.config["STORAGE_QUARANTINE"],
        "processed": current_app.config["STORAGE_PROCESSED"],
    }.get(target_area)
    if not target_dir or not os.path.exists(current_path):
        return
    os.makedirs(target_dir, exist_ok=True)
    target_path = os.path.join(target_dir, doc.stored_filename)
    if os.path.abspath(current_path) != os.path.abspath(target_path):
        shutil.move(current_path, target_path)
    doc.storage_area = target_area
