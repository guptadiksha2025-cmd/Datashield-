"""
Adaptive Risk Engine (Prototype Configurable Weights & Thresholds).
Combines all security signals into a 0-100 risk score with per-rule contributions,
avoids double-counting correlated signals, and enforces deterministic backend decisions.
Note: All weights and thresholds are prototype configuration values, not proven or optimal values.
"""
from app.constants import (
    APPROVED_DESTINATIONS,
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_PRECEDENCE,
    DECISION_REQUIRE_APPROVAL,
    DECISION_RESTRICT,
    DECISION_WARN,
    KS_MILD,
    KS_SIGNIFICANT,
    RISK_CRITICAL,
    RISK_ELEVATED,
    RISK_HIGH,
    RISK_LOW,
    RISK_MODERATE,
    SENS_CONFIDENTIAL,
    SENS_HIGHLY_SENSITIVE,
)
from app.extensions import db
from app.models.audit import SystemSetting
from app.models.risk import RiskAssessment, RiskContribution
from app.services.explainability import build_explanation
from app.utils import generate_code, safe_json_dumps, utcnow


def get_risk_thresholds() -> dict:
    """Read configurable prototype thresholds from SystemSetting with safe defaults."""
    defaults = {
        "risk_warn_threshold": 25.0,
        "risk_approval_threshold": 50.0,
        "risk_restrict_threshold": 70.0,
        "risk_block_threshold": 88.0,
        "bulk_record_threshold": 50.0,
    }
    rows = SystemSetting.query.filter(SystemSetting.key.in_(list(defaults.keys()))).all()
    for r in rows:
        try:
            defaults[r.key] = float(r.value)
        except (TypeError, ValueError):
            pass
    return defaults


def calculate_adaptive_risk(
    *,
    actor_type: str,
    actor_code: str,
    actor_role: str,
    session_id: int | None,
    session_code: str = "",
    resource_id: int | None = None,
    resource_ref: str = "",
    resource_sensitivity: str = SENS_CONFIDENTIAL,
    operation: str = "VIEW",
    destination: str = "INTERNAL_PORTAL",
    record_count: int = 1,
    authenticated: bool = True,
    permission_granted: bool = True,
    cross_customer_violation: bool = False,
    device_familiar: bool = True,
    location_familiar: bool = True,
    is_working_hours: bool = True,
    recent_failed_logins: int = 0,
    rate_limit_exceeded: bool = False,
    uba_anomalies: list[str] | None = None,
    sequence_info: dict | None = None,
    keystroke_status: dict | None = None,
    prompt_injection_info: dict | None = None,
    content_inspection_info: dict | None = None,
    document_scan_status: str = "",
    document_id: int | None = None,
    firewall_event_id: int | None = None,
    policy_eval_result: dict | None = None,
    honey_token_triggered: bool = False,
    role_baseline_high_volume_ok: bool = False,
    baseline_source: str = "Role-level baseline",
    baseline_version: str = "v1.0-proto",
    is_synthetic: bool = False,
) -> RiskAssessment:
    """
    Calculate adaptive risk (0..100), record contributing rules, generate XAI explanation,
    and enforce deterministic security response.
    """
    thresholds = get_risk_thresholds()
    uba_anomalies = uba_anomalies or []
    sequence_info = sequence_info or {}
    keystroke_status = keystroke_status or {}
    prompt_injection_info = prompt_injection_info or {}
    content_inspection_info = content_inspection_info or {}
    policy_eval_result = policy_eval_result or {"final_decision": DECISION_ALLOW, "matched_policy_codes": []}

    contributions = []
    score = 0.0
    hard_override = False
    hard_override_reason = ""

    def _add(rule_id: str, feature: str, cond: str, weight: float, evidence: str, contrib: float, direction: str, expl: str):
        nonlocal score
        score += contrib
        contributions.append({
            "rule_id": rule_id,
            "feature_name": feature,
            "trigger_condition": cond,
            "prototype_weight": weight,
            "observed_evidence": evidence[:250],
            "risk_contribution": round(contrib, 2),
            "direction": direction,
            "explanation": expl[:250],
        })

    # 1. Authentication / Authorization Hard Controls
    if not authenticated:
        hard_override = True
        hard_override_reason = "Unauthenticated access attempt."
        _add("R_AUTH_01", "Authentication Status", "authenticated == False", 95.0, "Unauthenticated request", 95.0, "INCREASE", "Unauthenticated users cannot access protected banking resources.")

    if cross_customer_violation or not permission_granted:
        hard_override = True
        hard_override_reason = "Authorization / cross-customer boundary violation."
        _add("R_PERM_01", "Object & Role Authorization", "permission_granted == False", 90.0, f"Role {actor_role} denied for {operation}", 90.0, "INCREASE", "User lacks required permission or attempted cross-customer record access.")

    # 2. Prompt Injection & Fail-Closed Scan Gate
    pi_risk = float(prompt_injection_info.get("prompt_injection_risk") or 0.0)
    pi_active = int(prompt_injection_info.get("active_threat_count") or 0)
    pi_cls = prompt_injection_info.get("classification", "BENIGN / INFORMATIONAL")
    if pi_active > 0:
        contrib = min(55.0, max(28.0, pi_risk * 0.55))
        _add("R_PI_01", "Prompt Injection Findings", "active_threat_count > 0", 55.0, f"{pi_active} finding(s), class={pi_cls}", contrib, "INCREASE", "Detected malicious/manipulative instruction patterns in content.")
        if pi_cls in {"CRITICAL", "POTENTIALLY MALICIOUS"}:
            hard_override = True
            hard_override_reason = f"Prompt injection severity ({pi_cls}) prohibits AI/unrestricted processing."

    if operation == "AI_PROCESS" and document_scan_status not in {"SCANNED", "APPROVED_FOR_AI", "COMPLETED"}:
        hard_override = True
        hard_override_reason = f"Fail-closed gate: document scan status is {document_scan_status or 'MISSING'}."
        _add("R_SCAN_01", "Document Scan Completeness", "scan_status not eligible", 85.0, f"Status={document_scan_status}", 85.0, "INCREASE", "Documents without a completed clean scan must never reach the AI assistant.")

    # 3. Resource Sensitivity & Operation
    if resource_sensitivity == SENS_HIGHLY_SENSITIVE and operation in {"EXPORT", "DOWNLOAD", "AI_PROCESS"}:
        _add("R_SENS_01", "Resource Sensitivity", "HIGHLY_SENSITIVE + data egress/AI", 14.0, f"{resource_sensitivity} / {operation}", 14.0, "INCREASE", "Operation targets highly sensitive financial records.")
    elif resource_sensitivity == SENS_CONFIDENTIAL and operation in {"EXPORT", "DOWNLOAD"}:
        _add("R_SENS_02", "Resource Sensitivity", "CONFIDENTIAL + export", 8.0, f"{resource_sensitivity} / {operation}", 8.0, "INCREASE", "Operation exports confidential records.")

    # 4. Content Inspection Findings (Informational vs Egress)
    if content_inspection_info.get("contains_sensitive_data") and operation in {"EXPORT", "DOWNLOAD"}:
        _add("R_CONT_01", "Financial Content Inspection", "Sensitive identifiers in export", 10.0, f"Entities: {content_inspection_info.get('entity_counts', {})}", 10.0, "INCREASE", "Confidential identifiers (PAN/Account/Card/Salary) present in export payload.")

    # 5. Export Destination & Bulk Volume (avoid double counting role-expected analyst volume)
    dest_upper = (destination or "INTERNAL_PORTAL").upper()
    if operation in {"EXPORT", "DOWNLOAD"} and dest_upper not in APPROVED_DESTINATIONS:
        _add("R_DEST_01", "Export Destination", "destination not in APPROVED_DESTINATIONS", 24.0, f"Destination={dest_upper}", 24.0, "INCREASE", "Destination is unknown or unregistered in institution allowlist.")

    bulk_thresh = thresholds["bulk_record_threshold"]
    if record_count > bulk_thresh:
        if role_baseline_high_volume_ok and device_familiar and is_working_hours:
            _add("R_VOL_BASE", "Role-Baseline High Volume", "Authorized analyst normal volume", -5.0, f"{record_count} records consistent with {actor_role} baseline", 4.0, "DECREASE", "High record count aligns with authorized analyst role baseline during working hours.")
        else:
            vol_contrib = 20.0 if record_count >= 200 else 14.0
            _add("R_VOL_01", "Bulk Access Volume", f"record_count ({record_count}) > {bulk_thresh:.0f}", 20.0, f"{record_count} records requested", vol_contrib, "INCREASE", "Bulk record access exceeds standard operational volume.")

    # 6. Contextual Login & Environment Signals (avoid double-counting sequence vs isolated flags)
    if not device_familiar:
        _add("R_CTX_DEV", "Device Familiarity", "device_familiar == False", 15.0, "Unfamiliar device ID", 15.0, "INCREASE", "Request originated from an unrecognized device.")
    if not location_familiar:
        _add("R_CTX_LOC", "Location Familiarity", "location_familiar == False", 10.0, "Unfamiliar synthetic location", 10.0, "INCREASE", "Request originated from an unfamiliar geographic location.")
    if not is_working_hours and operation in {"EXPORT", "DOWNLOAD", "BULK_SEARCH", "ADMIN_ACTION"}:
        _add("R_CTX_HRS", "Working Hours", "Outside working hours for sensitive op", 14.0, f"Off-hours {operation}", 14.0, "INCREASE", "Sensitive data operation occurred outside configured banking hours.")

    if recent_failed_logins >= 3:
        _add("R_AUTH_FAIL", "Failed Login Sequence", "recent_failed_logins >= 3", 16.0, f"{recent_failed_logins} recent failures", 16.0, "INCREASE", "Multiple recent failed authentication attempts preceded this session.")

    # 7. Rate Limit & Honey-Token Signals
    if rate_limit_exceeded:
        _add("R_RATE_01", "API Rate Limit Violation", "rate_limit_exceeded == True", 22.0, "Exceeded per-minute API limit", 22.0, "INCREASE", "Burst API request rate exceeded configured threshold.")
        hard_override = True
        hard_override_reason = hard_override_reason or "API rate-limit violation requires temporary restriction."

    if honey_token_triggered:
        _add("R_HONEY_01", "Honey-Token Access", "Decoy resource accessed", 26.0, "Synthetic honey-token triggered", 26.0, "INCREASE", "Access to decoy resource warrants elevated risk and analyst investigation.")

    # 8. Correlated Sequence Bonus (takes precedence over raw anomaly count to prevent double counting)
    seq_bonus = float(sequence_info.get("sequence_risk_bonus") or 0.0)
    if seq_bonus > 0:
        _add("R_SEQ_01", "Correlated Activity Sequence", "Multi-stage anomaly correlation", 24.0, sequence_info.get("sequence_pattern", "Correlated sequence"), seq_bonus, "INCREASE", "Multiple correlated suspicious stages observed in the same window.")
    elif uba_anomalies:
        _add("R_UBA_01", "UBA Baseline Deviation", "Isolated UBA anomaly", 12.0, ", ".join(uba_anomalies[:3]), 10.0, "INCREASE", "Activity deviated from historical behavioural baseline.")

    # 9. Keystroke Dynamics (strictly supplementary evidence, capped at +10)
    ks_cls = keystroke_status.get("classification", "INSUFFICIENT DATA")
    if ks_cls == KS_SIGNIFICANT:
        _add("R_KS_01", "Keystroke Timing Dynamics", "Significant typing deviation (supplementary)", 10.0, keystroke_status.get("note", ks_cls), 10.0, "INCREASE", "Supplementary evidence: typing dwell/flight rhythm deviated significantly from enrolled profile.")
    elif ks_cls == KS_MILD:
        _add("R_KS_02", "Keystroke Timing Dynamics", "Mild typing deviation (supplementary)", 5.0, keystroke_status.get("note", ks_cls), 5.0, "INCREASE", "Supplementary evidence: mild typing deviation (non-conclusive).")

    # 10. Mitigating / Risk-Reducing Factors
    if authenticated and permission_granted and device_familiar and location_familiar and is_working_hours and not pi_active:
        _add("R_MIT_01", "Trusted Context Baseline", "Familiar device, location, working hours, authorized role", -10.0, f"Authorized {actor_role} on familiar context", -6.0, "DECREASE", "Familiar device, location, and authorized working-hour context reduce operational risk.")

    final_score = round(max(0.0, min(100.0, score)), 2)

    # Determine Risk Level
    if final_score >= 85.0:
        risk_level = RISK_CRITICAL
    elif final_score >= 65.0:
        risk_level = RISK_HIGH
    elif final_score >= 45.0:
        risk_level = RISK_ELEVATED
    elif final_score >= 22.0:
        risk_level = RISK_MODERATE
    else:
        risk_level = RISK_LOW

    # Score-based decision
    if final_score >= thresholds["risk_block_threshold"]:
        score_decision = DECISION_BLOCK
    elif final_score >= thresholds["risk_restrict_threshold"]:
        score_decision = DECISION_RESTRICT
    elif final_score >= thresholds["risk_approval_threshold"]:
        score_decision = DECISION_REQUIRE_APPROVAL
    elif final_score >= thresholds["risk_warn_threshold"]:
        score_decision = DECISION_WARN
    else:
        score_decision = DECISION_ALLOW

    # Unfamiliar device alone must NOT automatically BLOCK
    if (not device_familiar) and score_decision == DECISION_BLOCK and not hard_override and pi_active == 0 and not cross_customer_violation:
        score_decision = DECISION_WARN

    # Combine with Policy Engine final decision (most restrictive wins; hard overrides enforce BLOCK/RESTRICT)
    policy_decision = policy_eval_result.get("final_decision", DECISION_ALLOW)
    if DECISION_PRECEDENCE.get(policy_decision, 0) > DECISION_PRECEDENCE.get(score_decision, 0):
        recommended = policy_decision
    else:
        recommended = score_decision

    if hard_override and DECISION_PRECEDENCE.get(recommended, 0) < DECISION_PRECEDENCE[DECISION_RESTRICT]:
        recommended = DECISION_BLOCK if (not authenticated or cross_customer_violation or not permission_granted or pi_cls == "CRITICAL") else DECISION_RESTRICT

    # If operation is VIEW/normal login with only unfamiliar device (and no bulk export/PI), keep at WARN
    if operation in {"LOGIN", "VIEW"} and not hard_override and not honey_token_triggered and not sequence_info.get("is_correlated_threat"):
        if not device_familiar and recommended in {DECISION_BLOCK, DECISION_RESTRICT}:
            recommended = DECISION_WARN

    matched_policies_str = ", ".join(policy_eval_result.get("matched_policy_codes") or []) or "None"

    explanation_text, explanation_struct = build_explanation(
        actor_code=actor_code,
        actor_role=actor_role,
        operation=operation,
        resource_ref=resource_ref or resource_sensitivity,
        resource_sensitivity=resource_sensitivity,
        session_code=session_code,
        destination=dest_upper,
        record_count=record_count,
        baseline_source=baseline_source,
        baseline_version=baseline_version,
        contributions=contributions,
        keystroke_status=keystroke_status,
        matched_policies=matched_policies_str,
        recommended_action=recommended,
        risk_score=final_score,
        hard_override_reason=hard_override_reason,
    )

    assessment = RiskAssessment(
        assessment_code=generate_code("RSK", 10),
        actor_type=actor_type,
        actor_code=actor_code,
        actor_role=actor_role,
        session_id=session_id,
        resource_id=resource_id,
        document_id=document_id,
        firewall_event_id=firewall_event_id,
        baseline_version=baseline_version,
        matched_policy_summary=matched_policies_str[:255],
        risk_inputs_json=safe_json_dumps({
            "operation": operation,
            "resource_sensitivity": resource_sensitivity,
            "destination": dest_upper,
            "record_count": record_count,
            "device_familiar": device_familiar,
            "location_familiar": location_familiar,
            "is_working_hours": is_working_hours,
            "recent_failed_logins": recent_failed_logins,
            "rate_limit_exceeded": rate_limit_exceeded,
            "honey_token_triggered": honey_token_triggered,
            "keystroke_classification": ks_cls,
            "prompt_injection_active": pi_active,
            "prototype_weights_note": "Prototype configuration weights (0-100); not production-calibrated.",
        }),
        risk_score=final_score,
        risk_level=risk_level,
        recommended_action=recommended,
        hard_override_applied=hard_override,
        explanation_text=explanation_text,
        explanation_structured_json=safe_json_dumps(explanation_struct),
        is_synthetic=is_synthetic,
        timestamp=utcnow(),
    )
    db.session.add(assessment)
    db.session.flush()

    for c in contributions:
        db.session.add(
            RiskContribution(
                risk_assessment_id=assessment.id,
                **c,
            )
        )
    db.session.flush()
    return assessment
