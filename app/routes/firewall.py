"""Application Firewall API Gateway and Honey-Token Monitoring Endpoints."""
from flask import Blueprint, g, jsonify, request
from app.constants import SENS_HIGHLY_SENSITIVE
from app.extensions import db
from app.services.access_monitor import check_and_trigger_honey_token
from app.services.security_agent import security_agent

firewall_bp = Blueprint("firewall", __name__, url_prefix="/api/firewall")


@firewall_bp.route("/evaluate", methods=["POST"])
def evaluate_api():
    """Protected API gateway endpoint verifying that unauthenticated or unauthorized calls are blocked."""
    payload = request.get_json(silent=True) or {}
    authenticated = g.current_actor is not None
    ev = security_agent.evaluate_request(
        actor_type=g.actor_type or "ANONYMOUS",
        actor_code=g.actor_code or "ANON",
        actor_role=g.actor_role or "ANONYMOUS",
        user_permissions=g.permissions,
        required_permission=payload.get("required_permission", "view_customer_documents"),
        session_obj=g.db_session,
        endpoint="/api/firewall/evaluate",
        method="POST",
        resource_type=payload.get("resource_type", "FINANCIAL_API"),
        resource_ref=payload.get("resource_ref", "API_RESOURCE"),
        resource_sensitivity=payload.get("resource_sensitivity", "CONFIDENTIAL"),
        operation=payload.get("operation", "API_QUERY"),
        destination=payload.get("destination", "INTERNAL_PORTAL"),
        record_count=int(payload.get("record_count", 1)),
        authenticated=authenticated,
    )
    status_code = 200 if ev["allowed"] else (401 if not authenticated else 403)
    return jsonify({
        "decision": ev["decision"],
        "allowed": ev["allowed"],
        "risk_score": ev["risk_assessment"].risk_score,
        "explanation": ev["risk_assessment"].explanation_text,
        "matched_policies": ev["policy_evaluation"]["matched_policy_codes"],
    }), status_code


@firewall_bp.route("/honey-token/<decoy_id>", methods=["GET"])
def honey_token_trap(decoy_id: str):
    """Monitored decoy endpoint for synthetic honey-token access detection."""
    actor_type = g.actor_type or "ANONYMOUS"
    actor_code = g.actor_code or "ANON"
    ht_ev = check_and_trigger_honey_token(
        decoy_identifier=decoy_id,
        actor_type=actor_type,
        actor_code=actor_code,
        session_id=g.db_session.id if g.db_session else None,
        access_context=f"Direct API trap hit: /api/firewall/honey-token/{decoy_id}",
    )
    if ht_ev:
        ev = security_agent.evaluate_request(
            actor_type=actor_type,
            actor_code=actor_code,
            actor_role=g.actor_role or "ANONYMOUS",
            user_permissions=g.permissions,
            session_obj=g.db_session,
            endpoint=f"/api/firewall/honey-token/{decoy_id}",
            method="GET",
            resource_type="HONEY_TOKEN",
            resource_ref=decoy_id,
            resource_sensitivity=SENS_HIGHLY_SENSITIVE,
            operation="VIEW",
            authenticated=(g.current_actor is not None),
            honey_token_triggered=True,
        )
        return jsonify({"status": "DETECTED", "decision": ev["decision"], "risk_score": ev["risk_assessment"].risk_score}), 403
    db.session.commit()
    return jsonify({"status": "NOT_FOUND"}), 404
