"""
Server-Side Export Protection Module.
Evaluates every export through the central DataShield Adaptive Security Agent
before any export file is generated or delivered.
"""
import json
import os
from flask import current_app
from app.constants import (
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_REQUIRE_APPROVAL,
    DECISION_RESTRICT,
    DECISION_WARN,
)
from app.services.approval_workflow import create_approval_request
from app.services.content_inspection import inspect_payload_content
from app.utils import generate_code


def request_protected_export(
    *,
    security_agent,
    actor_type: str,
    actor_code: str,
    actor_role: str,
    user_permissions: set[str],
    session_obj,
    endpoint: str,
    resource_type: str,
    resource_ref: str,
    resource_sensitivity: str,
    destination: str,
    records: list[dict],
    record_count_override: int | None = None,
    document_id: int | None = None,
    document_scan_status: str = "SCANNED",
    device_familiar: bool = True,
    location_familiar: bool = True,
    is_working_hours: bool | None = None,
    recent_failed_logins_override: int | None = None,
    honey_token_triggered: bool = False,
    is_synthetic: bool = False,
) -> dict:
    """
    Execute full security evaluation for an export request.
    Never generates an export file before authorization succeeds.
    """
    rec_count = record_count_override if record_count_override is not None else len(records)
    raw_preview = json.dumps(records[:20], default=str)
    content_info = inspect_payload_content(raw_preview, resource_type=resource_type)

    eval_result = security_agent.evaluate_request(
        actor_type=actor_type,
        actor_code=actor_code,
        actor_role=actor_role,
        user_permissions=user_permissions,
        required_permission="export_financial_data",
        session_obj=session_obj,
        endpoint=endpoint,
        method="POST",
        resource_type=resource_type,
        resource_ref=resource_ref,
        resource_sensitivity=resource_sensitivity,
        operation="EXPORT",
        destination=destination,
        record_count=rec_count,
        document_id=document_id,
        document_scan_status=document_scan_status,
        content_inspection_info=content_info,
        device_familiar=device_familiar,
        location_familiar=location_familiar,
        is_working_hours=is_working_hours,
        recent_failed_logins_override=recent_failed_logins_override,
        honey_token_triggered=honey_token_triggered,
        is_synthetic=is_synthetic,
    )

    decision = eval_result["decision"]
    assessment = eval_result["risk_assessment"]

    if decision in {DECISION_BLOCK, DECISION_RESTRICT}:
        return {
            "allowed": False,
            "decision": decision,
            "risk_score": assessment.risk_score,
            "explanation": assessment.explanation_text,
            "assessment_code": assessment.assessment_code,
            "approval_code": None,
            "export_filename": None,
            "message": f"Export {decision.lower()}: {assessment.explanation_text}",
        }

    if decision == DECISION_REQUIRE_APPROVAL:
        masked_text, _ = content_info["masked_preview"]
        apr = create_approval_request(
            requester_type=actor_type,
            requester_code=actor_code,
            requester_role=actor_role,
            session_id=session_obj.id if session_obj else None,
            operation_type="EXPORT",
            resource_type=resource_type,
            resource_ref=resource_ref,
            document_id=document_id,
            destination=destination,
            record_count=rec_count,
            matched_policy=assessment.matched_policy_summary,
            risk_assessment_id=assessment.id,
            risk_score=assessment.risk_score,
            explanation=assessment.explanation_text,
            payload_spec={"masked_records": masked_text[:4000], "record_count": rec_count},
            is_synthetic=is_synthetic,
        )
        return {
            "allowed": False,
            "decision": decision,
            "risk_score": assessment.risk_score,
            "explanation": assessment.explanation_text,
            "assessment_code": assessment.assessment_code,
            "approval_code": apr.approval_code,
            "export_filename": None,
            "message": f"Export held for supervisor approval ({apr.approval_code}).",
        }

    # ALLOW or WARN -> Generate controlled export file in storage/approved_exports/
    export_dir = current_app.config["STORAGE_EXPORTS"]
    os.makedirs(export_dir, exist_ok=True)
    fname = f"EXPORT_{actor_code}_{generate_code('DAT', 8)}.json"
    fpath = os.path.join(export_dir, fname)
    masked_preview, masked_cnt = content_info["masked_preview"]

    with open(fpath, "w", encoding="utf-8") as fh:
        json.dump(
            {
                "exported_by": actor_code,
                "role": actor_role,
                "destination": destination,
                "record_count": rec_count,
                "decision": decision,
                "masked_entities_count": masked_cnt,
                "records_preview": masked_preview,
            },
            fh,
            indent=2,
        )

    return {
        "allowed": True,
        "decision": decision,
        "risk_score": assessment.risk_score,
        "explanation": assessment.explanation_text,
        "assessment_code": assessment.assessment_code,
        "approval_code": None,
        "export_filename": fname,
        "export_path": fpath,
        "message": f"Export permitted ({decision}). Masked {masked_cnt} sensitive values.",
    }
