"""
Approval Workflow Service for high-risk exports and restricted operations.
Never allows approval to bypass a mandatory hard security block; rechecks all
permissions and security conditions after approval before releasing any export.
"""
import json
import os
from flask import current_app
from app.constants import (
    ACTOR_EMPLOYEE,
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_RESTRICT,
    DECISION_WARN,
)
from app.extensions import db
from app.models.audit import ApprovalRequest
from app.models.document import Document
from app.services.audit_logger import record_audit
from app.services.notification_service import create_notification, notify_admins
from app.utils import generate_code, safe_json_loads, utcnow


def create_approval_request(
    *,
    requester_type: str,
    requester_code: str,
    requester_role: str,
    session_id: int | None,
    operation_type: str,
    resource_type: str,
    resource_ref: str,
    document_id: int | None,
    destination: str,
    record_count: int,
    matched_policy: str,
    risk_assessment_id: int | None,
    risk_score: float,
    explanation: str,
    payload_spec: dict,
    is_synthetic: bool = False,
) -> ApprovalRequest:
    req = ApprovalRequest(
        approval_code=generate_code("APR", 8),
        requester_type=requester_type,
        requester_code=requester_code,
        requester_role=requester_role,
        session_id=session_id,
        operation_type=operation_type,
        resource_type=resource_type,
        resource_ref=resource_ref,
        document_id=document_id,
        destination=destination,
        record_count=record_count,
        matched_policy=matched_policy[:160],
        risk_assessment_id=risk_assessment_id,
        risk_score=risk_score,
        explanation=explanation,
        payload_spec_json=json.dumps(payload_spec, default=str),
        status="PENDING",
        is_synthetic=is_synthetic,
        created_at=utcnow(),
    )
    db.session.add(req)
    db.session.flush()

    notify_admins(
        category="APPROVAL_REQUIRED",
        title=f"Approval Required: {req.approval_code} ({operation_type})",
        message=f"{requester_code} ({requester_role}) requested {operation_type} of {record_count} record(s) to {destination}. Risk={risk_score:.1f}.",
        severity="HIGH" if risk_score >= 65 else "MEDIUM",
        related_ref=req.approval_code,
    )
    return req


def process_approval_decision(
    *,
    approval_req: ApprovalRequest,
    approver_code: str,
    approver_role: str,
    approve: bool,
    reason: str,
) -> dict:
    """
    Approve or reject a pending request.
    On approval, rechecks document scan status and mandatory security rules before
    generating the export file in storage/approved_exports/.
    """
    if approver_role not in {"MANAGER", "ADMIN", "SECURITY_ANALYST"}:
        raise PermissionError("Actor lacks authority to approve/reject export requests.")

    if approval_req.status != "PENDING":
        return {"status": approval_req.status, "message": "Request has already been reviewed."}

    now = utcnow()
    approval_req.approver_code = approver_code
    approval_req.approver_role = approver_role
    approval_req.decision_reason = (reason or "").strip()[:255]
    approval_req.reviewed_at = now

    if not approve:
        approval_req.status = "REJECTED"
        create_notification(
            recipient_type=approval_req.requester_type,
            recipient_code=approval_req.requester_code,
            category="EXPORT_REJECTED",
            severity="MEDIUM",
            title=f"Export Request {approval_req.approval_code} Rejected",
            message=f"Rejected by {approver_code}: {approval_req.decision_reason}",
            related_ref=approval_req.approval_code,
        )
        record_audit(
            event_type="APPROVAL_REJECTED",
            actor_type="ADMIN" if approver_role == "ADMIN" else ACTOR_EMPLOYEE,
            actor_code=approver_code,
            actor_role=approver_role,
            resource_ref=approval_req.approval_code,
            document_id=approval_req.document_id,
            action_details=f"Rejected approval {approval_req.approval_code}",
            security_decision=DECISION_BLOCK,
            evidence_summary=approval_req.decision_reason,
            commit=False,
        )
        db.session.flush()
        return {"status": "REJECTED", "message": "Approval request rejected."}

    # Recheck mandatory security conditions after approval
    if approval_req.document_id:
        doc = db.session.get(Document, approval_req.document_id)
        if not doc or doc.scan_status in {"BLOCKED", "FAILED", "RESTRICTED"} or doc.security_decision == DECISION_BLOCK:
            approval_req.status = "BLOCKED_ON_RECHECK"
            record_audit(
                event_type="APPROVAL_BLOCKED_ON_RECHECK",
                actor_type="ADMIN" if approver_role == "ADMIN" else ACTOR_EMPLOYEE,
                actor_code=approver_code,
                actor_role=approver_role,
                resource_ref=approval_req.approval_code,
                document_id=approval_req.document_id,
                action_details=f"Approval {approval_req.approval_code} blocked on mandatory security recheck.",
                security_decision=DECISION_BLOCK,
                evidence_summary="Document failed mandatory security status recheck.",
                commit=False,
            )
            db.session.flush()
            return {
                "status": "BLOCKED_ON_RECHECK",
                "message": "Mandatory policy check failed on re-evaluation: blocked/failed document cannot be exported.",
            }

    # Generate controlled approved export file
    token = generate_code("EXP", 12)
    filename = f"{approval_req.approval_code}_{token}.json"
    export_dir = current_app.config["STORAGE_EXPORTS"]
    os.makedirs(export_dir, exist_ok=True)
    export_path = os.path.join(export_dir, filename)

    spec = safe_json_loads(approval_req.payload_spec_json, {})
    export_payload = {
        "approval_code": approval_req.approval_code,
        "approved_by": approver_code,
        "approved_at": now.isoformat(),
        "requester": approval_req.requester_code,
        "destination": approval_req.destination,
        "resource_ref": approval_req.resource_ref,
        "record_count": approval_req.record_count,
        "data_summary": spec.get("masked_records", spec),
    }
    with open(export_path, "w", encoding="utf-8") as fh:
        json.dump(export_payload, fh, indent=2, default=str)

    approval_req.status = "APPROVED"
    approval_req.export_token = token
    approval_req.export_filename = filename

    create_notification(
        recipient_type=approval_req.requester_type,
        recipient_code=approval_req.requester_code,
        category="EXPORT_APPROVED",
        severity="INFO",
        title=f"Export Request {approval_req.approval_code} Approved",
        message=f"Approved by {approver_code}. Controlled export artifact is ready for download.",
        related_ref=approval_req.approval_code,
    )
    record_audit(
        event_type="APPROVAL_GRANTED",
        actor_type="ADMIN" if approver_role == "ADMIN" else ACTOR_EMPLOYEE,
        actor_code=approver_code,
        actor_role=approver_role,
        resource_ref=approval_req.approval_code,
        document_id=approval_req.document_id,
        action_details=f"Approved export {approval_req.approval_code} after recheck",
        security_decision=DECISION_ALLOW,
        evidence_summary=approval_req.decision_reason or "Approved by authorized reviewer.",
        commit=False,
    )
    db.session.flush()
    return {
        "status": "APPROVED",
        "export_token": token,
        "export_filename": filename,
        "message": "Export approved and generated after security recheck.",
    }
