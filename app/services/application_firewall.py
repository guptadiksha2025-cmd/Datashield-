"""
Application Firewall Service: records API requests, checks rate limits, invokes the
Policy Engine, and persists ApplicationFirewallEvent + PolicyEvaluationResult records.
"""
from datetime import timedelta
from flask import current_app, has_app_context
from app.extensions import db
from app.models.policy import APIRequest, ApplicationFirewallEvent, PolicyEvaluationResult
from app.services.policy_engine import evaluate_policies
from app.utils import generate_code, safe_json_dumps, utcnow


def check_and_record_api_request(
    *,
    actor_type: str,
    actor_code: str,
    session_id: int | None,
    endpoint: str,
    method: str,
    device_id: str = "web-browser",
    ip_or_source: str = "127.0.0.1",
    rate_limit_override: int | None = None,
) -> tuple[APIRequest, bool]:
    """
    Record an API request and determine if per-user/per-endpoint rate limit was exceeded.
    """
    limit = (
        rate_limit_override
        if rate_limit_override is not None
        else (current_app.config.get("RATE_LIMIT_PER_MINUTE", 60) if has_app_context() else 60)
    )
    window_start = utcnow() - timedelta(minutes=1)
    recent_count = APIRequest.query.filter(
        APIRequest.actor_code == actor_code,
        APIRequest.timestamp >= window_start,
    ).count()
    exceeded = recent_count >= limit

    req_rec = APIRequest(
        request_code=generate_code("API", 10),
        actor_type=actor_type,
        actor_code=actor_code,
        session_id=session_id,
        endpoint=endpoint[:160],
        method=method[:10],
        ip_or_source=ip_or_source[:80],
        device_id=device_id[:80],
        status_code=429 if exceeded else 200,
        rate_limited=exceeded,
        timestamp=utcnow(),
    )
    db.session.add(req_rec)
    db.session.flush()
    return req_rec, exceeded


def evaluate_firewall_request(
    *,
    api_request: APIRequest | None,
    actor_type: str,
    actor_code: str,
    actor_role: str,
    session_id: int | None,
    endpoint: str,
    method: str,
    resource_id: int | None,
    resource_type: str,
    resource_sensitivity: str,
    operation: str,
    destination: str,
    record_count: int,
    policy_context: dict,
    risk_score: float = 0.0,
    is_synthetic: bool = False,
) -> tuple[ApplicationFirewallEvent, dict]:
    """
    Run the 12-policy evaluation and persist ApplicationFirewallEvent + PolicyEvaluationResult rows.
    """
    pol_result = evaluate_policies(policy_context)
    matched_codes = pol_result["matched_policy_codes"]
    decision = pol_result["final_decision"]

    reasons = [
        f"[{ev['policy_code']}] {ev['reason']}"
        for ev in pol_result["evaluations"]
        if ev["matched"]
    ]
    reason_text = " | ".join(reasons) if reasons else "All applicable firewall policies satisfied."

    fw_event = ApplicationFirewallEvent(
        event_code=generate_code("FW", 10),
        api_request_id=api_request.id if api_request else None,
        actor_type=actor_type,
        actor_code=actor_code,
        actor_role=actor_role,
        session_id=session_id,
        endpoint=endpoint[:160],
        method=method[:10],
        resource_id=resource_id,
        resource_type=resource_type[:50],
        resource_sensitivity=resource_sensitivity[:30],
        operation=operation[:40],
        destination=destination[:80],
        record_count=record_count,
        decision=decision,
        matched_policy_codes_json=safe_json_dumps(matched_codes),
        risk_score=risk_score,
        reason=reason_text,
        is_synthetic=is_synthetic,
        timestamp=utcnow(),
    )
    db.session.add(fw_event)
    db.session.flush()

    for ev in pol_result["evaluations"]:
        db.session.add(
            PolicyEvaluationResult(
                firewall_event_id=fw_event.id,
                policy_id=ev["policy_id"],
                matched=ev["matched"],
                action=ev["action"],
                reason=ev["reason"][:255],
                evaluated_at=utcnow(),
            )
        )

    db.session.flush()
    return fw_event, pol_result
