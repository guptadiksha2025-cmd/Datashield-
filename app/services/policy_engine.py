"""
Database-Driven Policy Engine evaluating all 12 configurable Firewall Policies in priority order.
Mandatory security restrictions never get overridden by an ordinary ALLOW rule.
"""
from app.constants import (
    APPROVED_DESTINATIONS,
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_PRECEDENCE,
    DECISION_REQUIRE_APPROVAL,
    DECISION_RESTRICT,
    DECISION_WARN,
    SENS_CONFIDENTIAL,
    SENS_HIGHLY_SENSITIVE,
)
from app.models.policy import FirewallPolicy
from app.utils import safe_json_loads


def evaluate_policies(context: dict) -> dict:
    """
    Evaluate all enabled database policies against a request context.
    Context keys:
      authenticated (bool), actor_role (str), user_permissions (set/list),
      required_permission (str), resource_sensitivity (str), operation (str),
      destination (str), record_count (int), is_working_hours (bool),
      device_familiar (bool), location_familiar (bool), rate_limit_exceeded (bool),
      contains_sensitive_content (bool), uba_anomaly_score (float),
      prompt_injection_detected (bool), prompt_injection_severity (str),
      document_scan_status (str), risk_score_estimate (float),
      cross_customer_violation (bool), honey_token_triggered (bool),
      role_baseline_high_volume_ok (bool)
    """
    policies = (
        FirewallPolicy.query.filter_by(enabled=True)
        .order_by(FirewallPolicy.priority.asc(), FirewallPolicy.policy_number.asc())
        .all()
    )

    results = []
    matched_policies = []
    highest_decision = DECISION_ALLOW
    mandatory_decision = None

    for pol in policies:
        matched, reason, action_taken = _evaluate_single_policy(pol, context)
        results.append({
            "policy": pol,
            "policy_id": pol.id,
            "policy_number": pol.policy_number,
            "policy_code": pol.policy_code,
            "policy_name": pol.name,
            "priority": pol.priority,
            "is_mandatory": pol.is_mandatory,
            "matched": matched,
            "action": action_taken if matched else DECISION_ALLOW,
            "reason": reason,
        })
        if matched:
            matched_policies.append(pol.policy_code)
            if DECISION_PRECEDENCE.get(action_taken, 0) > DECISION_PRECEDENCE.get(highest_decision, 0):
                highest_decision = action_taken
            if pol.is_mandatory:
                if mandatory_decision is None or (
                    DECISION_PRECEDENCE.get(action_taken, 0) > DECISION_PRECEDENCE.get(mandatory_decision, 0)
                ):
                    mandatory_decision = action_taken

    if mandatory_decision and DECISION_PRECEDENCE.get(mandatory_decision, 0) >= DECISION_PRECEDENCE.get(highest_decision, 0):
        final_decision = mandatory_decision
    else:
        final_decision = highest_decision

    return {
        "final_decision": final_decision,
        "mandatory_decision": mandatory_decision,
        "matched_policy_codes": matched_policies,
        "evaluations": results,
    }


def _evaluate_single_policy(pol: FirewallPolicy, ctx: dict) -> tuple[bool, str, str]:
    pnum = pol.policy_number
    configured_action = pol.action or DECISION_WARN

    roles_filter = safe_json_loads(pol.user_roles_json, [])
    sens_filter = safe_json_loads(pol.sensitivity_levels_json, [])
    ops_filter = safe_json_loads(pol.operations_json, [])
    dest_rules = safe_json_loads(pol.destination_rules_json, {})
    time_win = safe_json_loads(pol.time_window_json, {})

    actor_role = ctx.get("actor_role", "ANONYMOUS")
    operation = (ctx.get("operation") or "VIEW").upper()
    sensitivity = (ctx.get("resource_sensitivity") or SENS_CONFIDENTIAL).upper()
    destination = (ctx.get("destination") or "INTERNAL_PORTAL").upper()
    record_count = int(ctx.get("record_count") or 1)

    if roles_filter and actor_role not in roles_filter and pnum not in {1, 2}:
        return False, "Role outside policy target scope.", configured_action

    # Policy 1: Authentication and Role Authorization
    if pnum == 1:
        if not ctx.get("authenticated", False):
            return True, "Unauthenticated request to protected financial resource.", configured_action
        allowed_roles = ctx.get("endpoint_allowed_roles")
        if allowed_roles and actor_role not in allowed_roles:
            return True, f"Role '{actor_role}' is not authorized for this portal/endpoint.", configured_action
        return False, "Authenticated and role verified.", DECISION_ALLOW

    # Policy 2: Resource Permission Enforcement
    if pnum == 2:
        if ctx.get("cross_customer_violation", False):
            return True, "Object-level authorization failure: cross-customer access denied.", DECISION_BLOCK
        req_perm = ctx.get("required_permission")
        user_perms = set(ctx.get("user_permissions") or [])
        if req_perm and req_perm not in user_perms:
            return True, f"Missing required permission '{req_perm}' for operation '{operation}'.", configured_action
        return False, "Required resource permission satisfied.", DECISION_ALLOW

    # Policy 3: Financial Data Sensitivity
    if pnum == 3:
        target_sens = sens_filter or [SENS_CONFIDENTIAL, SENS_HIGHLY_SENSITIVE]
        target_ops = ops_filter or ["EXPORT", "DOWNLOAD", "AI_PROCESS"]
        if sensitivity in target_sens and operation in target_ops:
            return True, f"Sensitive financial resource ({sensitivity}) accessed for '{operation}'.", configured_action
        return False, "Resource sensitivity within normal view parameters.", DECISION_ALLOW

    # Policy 4: Sensitive Content Inspection
    if pnum == 4:
        if ctx.get("contains_sensitive_content", False) and operation in (ops_filter or ["EXPORT", "DOWNLOAD", "AI_PROCESS", "API_QUERY"]):
            return True, "Content inspection detected confidential identifiers (PAN/Account/Card/Salary) requiring masking or control.", configured_action
        return False, "No unmasked sensitive disclosure detected.", DECISION_ALLOW

    # Policy 5: Export Destination Protection
    if pnum == 5:
        if operation in (ops_filter or ["EXPORT", "DOWNLOAD"]):
            approved = set(dest_rules.get("approved") or APPROVED_DESTINATIONS)
            if destination not in approved:
                return True, f"Export destination '{destination}' is not a registered or approved institution destination.", configured_action
        return False, "Destination is approved or internal.", DECISION_ALLOW

    # Policy 6: Record Count and Bulk Access Protection
    if pnum == 6:
        threshold = pol.max_record_count or 50
        if record_count > threshold and not ctx.get("role_baseline_high_volume_ok", False):
            return True, f"Requested record count ({record_count}) exceeds configured bulk threshold ({threshold}).", configured_action
        return False, f"Record count ({record_count}) within permitted threshold.", DECISION_ALLOW

    # Policy 7: API Rate Limiting
    if pnum == 7:
        if ctx.get("rate_limit_exceeded", False):
            return True, "Authenticated user or endpoint exceeded configured API request rate limit.", configured_action
        return False, "API request frequency within configured limits.", DECISION_ALLOW

    # Policy 8: Off-Hours Security
    if pnum == 8:
        sensitive_ops = ops_filter or ["EXPORT", "DOWNLOAD", "BULK_SEARCH", "AI_PROCESS", "ADMIN_ACTION"]
        if not ctx.get("is_working_hours", True) and operation in sensitive_ops and sensitivity in (sens_filter or [SENS_CONFIDENTIAL, SENS_HIGHLY_SENSITIVE]):
            return True, "Sensitive operation attempted outside configured working hours.", configured_action
        return False, "Operation within configured working hours or low sensitivity.", DECISION_ALLOW

    # Policy 9: Unfamiliar Device and Context
    if pnum == 9:
        if (not ctx.get("device_familiar", True)) or (not ctx.get("location_familiar", True)):
            return True, "Access initiated from an unfamiliar device or synthetic location.", configured_action
        return False, "Familiar device and location verified.", DECISION_ALLOW

    # Policy 10: Behavioural Risk Protection
    if pnum == 10:
        uba_score = float(ctx.get("uba_anomaly_score") or 0.0)
        if uba_score >= 45.0 or ctx.get("honey_token_triggered", False):
            return True, f"Correlated UBA anomaly score ({uba_score:.1f}) or decoy honey-token trigger detected.", configured_action
        return False, "Behavioural risk within normal baseline.", DECISION_ALLOW

    # Policy 11: Prompt Injection and Malicious Content Protection
    if pnum == 11:
        pi_detected = ctx.get("prompt_injection_detected", False)
        scan_status = (ctx.get("document_scan_status") or "").upper()
        if pi_detected:
            sev = ctx.get("prompt_injection_severity", "HIGH")
            act = DECISION_BLOCK if sev in {"CRITICAL", "HIGH"} else DECISION_RESTRICT
            return True, f"Prompt injection / malicious instruction detected (severity: {sev}).", act
        if operation == "AI_PROCESS" and scan_status not in {"SCANNED", "APPROVED_FOR_AI", "COMPLETED"}:
            return True, f"Fail-closed gate: document scan status '{scan_status}' is not eligible for AI processing.", DECISION_BLOCK
        return False, "No active prompt injection threat.", DECISION_ALLOW

    # Policy 12: High-Risk Export and Approval Protection
    if pnum == 12:
        if operation in (ops_filter or ["EXPORT", "DOWNLOAD"]):
            risk_est = float(ctx.get("risk_score_estimate") or 0.0)
            unapproved_dest = destination not in APPROVED_DESTINATIONS
            if risk_est >= 55.0 or (sensitivity == SENS_HIGHLY_SENSITIVE and (unapproved_dest or not ctx.get("is_working_hours", True) or not ctx.get("device_familiar", True))):
                return True, "High-risk export involving sensitive financial data requires supervisor approval.", configured_action
        return False, "Export does not trigger elevated approval threshold.", DECISION_ALLOW

    return False, "No condition matched.", DECISION_ALLOW
