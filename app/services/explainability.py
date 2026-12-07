"""
Explainable AI (XAI) Evidence Aggregation Engine.
Generates short, plain-English explanations from stored security evidence so anyone
can immediately understand why an activity was allowed, flagged, or blocked.
"""


_PLAIN_REASONS = {
    "Prompt Injection": "Suspicious prompt detected because it tries to override instructions or manipulate the AI.",
    "Authentication": "Blocked because the user is not signed in or lacks the required account permissions.",
    "Authorization": "Blocked because the user tried to access another customer's or restricted resource.",
    "Sensitivity": "Confidential or sensitive financial records were involved in this action.",
    "Destination": "Export destination is outside the approved bank channels and requires supervisor review.",
    "Bulk Volume": "Large number of records requested in one action, exceeding normal limits.",
    "Working Hours": "Sensitive action was performed outside normal banking working hours.",
    "Device / Context": "Sign-in came from an unfamiliar device or branch location.",
    "Failed Logins": "Recent repeated failed login attempts were detected before this action.",
    "Rate Limit": "Too many requests were sent in a short time.",
    "UBA Behaviour": "Activity pattern looks unusual compared to the user's normal history.",
    "Honey Token": "A monitored decoy record (honey token) was accessed.",
    "Keystroke": "Typing rhythm looked noticeably different from the user's normal pattern.",
}


def _simplify_reason(feature_name: str, evidence: str) -> str:
    for key, simple in _PLAIN_REASONS.items():
        if key.lower() in (feature_name or "").lower():
            return simple
    return (evidence or "Unusual security indicator detected.").strip()


def build_explanation(
    *,
    actor_code: str,
    actor_role: str,
    operation: str,
    resource_ref: str,
    resource_sensitivity: str,
    session_code: str,
    destination: str,
    record_count: int,
    baseline_source: str,
    baseline_version: str,
    contributions: list[dict],
    keystroke_status: dict,
    matched_policies: str,
    recommended_action: str,
    risk_score: float,
    hard_override_reason: str = "",
) -> tuple[str, dict]:
    """
    Build a concise, non-technical summary and a 12-point plain-English breakdown.
    """
    increasing = [c for c in contributions if c["direction"] == "INCREASE" and c["risk_contribution"] > 0]
    reducing = [c for c in contributions if c["direction"] == "DECREASE"]

    simple_reasons = []
    for c in increasing:
        r = _simplify_reason(c["feature_name"], c.get("observed_evidence", ""))
        if r not in simple_reasons:
            simple_reasons.append(r)

    ks_note = keystroke_status.get("note") or keystroke_status.get("classification", "No recent typing sample")

    if recommended_action == "BLOCK":
        next_step = "Action blocked. Review the alert and verify the user's permissions."
    elif recommended_action == "RESTRICT":
        next_step = "Action restricted. Confirm the user's identity before lifting access."
    elif recommended_action == "REQUIRE_APPROVAL":
        next_step = "Waiting for supervisor approval before allowing this export."
    elif recommended_action == "WARN":
        next_step = "Allowed with a warning. Keep an eye on this user's activity."
    else:
        next_step = "No action needed. Normal authorized activity."

    if hard_override_reason:
        main_reason = hard_override_reason
    elif simple_reasons:
        main_reason = " ".join(simple_reasons[:2])
    else:
        main_reason = "Activity matches the user's role permissions and normal working pattern."

    action_label = recommended_action.replace("_", " ").title()
    narrative = f"{action_label} ({risk_score:.0f}/100): {main_reason} {next_step}"

    structured = {
        "1_action_occurred": f"{operation} on {resource_ref} ({record_count} item(s))",
        "2_user": actor_code,
        "3_role": actor_role,
        "4_resource": f"{resource_ref} ({resource_sensitivity.lower()})",
        "5_session": session_code or "N/A",
        "6_baseline_comparison": "Compared against normal role activity",
        "7_risk_increasing_factors": [
            {"feature": c["feature_name"], "contribution": c["risk_contribution"], "evidence": _simplify_reason(c["feature_name"], c["observed_evidence"])}
            for c in increasing
        ],
        "8_risk_reducing_factors": [
            {"feature": c["feature_name"], "contribution": c["risk_contribution"], "evidence": "Matches normal trusted activity"}
            for c in reducing
        ],
        "9_keystroke_influence": ks_note,
        "10_matched_policies": matched_policies or "None",
        "11_decision_rationale": f"{action_label} (Risk {risk_score:.0f}/100) — {main_reason}",
        "12_analyst_next_step": next_step,
    }

    return narrative, structured
