"""
Sequence-Based Correlation Engine:
Detects multi-step attack/insider-threat sequences across login, access, and export events.
Example: Unfamiliar Login -> Failed Attempts -> Successful Login -> Confidential Searches -> Repeated API Queries -> Bulk Export.
"""
from datetime import timedelta
from app.models.behaviour import BehaviouralAnomaly
from app.models.session import DataAccessEvent, LoginEvent, Session
from app.extensions import db
from app.utils import generate_code, safe_json_loads, utcnow


def detect_correlated_sequence(
    *,
    actor_code: str,
    actor_type: str,
    session: Session | None = None,
    current_action: str = "",
    current_record_count: int = 1,
    is_synthetic: bool = False,
) -> dict:
    """
    Inspect recent login, session, and data access events for correlated multi-stage patterns.
    """
    now = utcnow()
    window = now - timedelta(hours=2)

    recent_logins = (
        LoginEvent.query.filter(
            LoginEvent.actor_code == actor_code,
            LoginEvent.timestamp >= window,
        )
        .order_by(LoginEvent.timestamp.asc())
        .all()
    )
    recent_accesses = (
        DataAccessEvent.query.filter(
            DataAccessEvent.actor_code == actor_code,
            DataAccessEvent.timestamp >= window,
        )
        .order_by(DataAccessEvent.timestamp.asc())
        .all()
    )

    stages = []
    has_unfamiliar_login = False
    has_failed_attempts = False
    has_success_after_fail = False
    has_conf_searches = False
    has_repeated_api = False
    has_bulk_export = False

    for lg in recent_logins:
        flags = safe_json_loads(lg.anomaly_flags_json, [])
        if not lg.device_familiar or not lg.location_familiar or "NEW_DEVICE" in flags:
            has_unfamiliar_login = True
        if not lg.success:
            has_failed_attempts = True
        if lg.success and lg.failed_count_recent >= 2:
            has_success_after_fail = True

    if has_unfamiliar_login:
        stages.append("Unfamiliar Login")
    if has_failed_attempts:
        stages.append("Failed Authentication Attempts")
    if has_success_after_fail or any(lg.success for lg in recent_logins):
        if has_failed_attempts:
            stages.append("Successful Login")

    conf_searches = sum(
        1 for a in recent_accesses
        if a.action in {"SEARCH", "VIEW"} and a.resource_sensitivity in {"CONFIDENTIAL", "HIGHLY_SENSITIVE"}
    )
    api_queries = sum(1 for a in recent_accesses if a.action == "API_QUERY")
    if session:
        api_queries = max(api_queries, session.api_query_count)
        conf_searches = max(conf_searches, session.search_count)

    if conf_searches >= 3:
        has_conf_searches = True
        stages.append("Confidential Searches")
    if api_queries >= 5:
        has_repeated_api = True
        stages.append("Repeated API Queries")
    if current_action.upper() in {"EXPORT", "DOWNLOAD"} and current_record_count >= 50:
        has_bulk_export = True
        stages.append("Bulk Export")
    elif any(a.action in {"EXPORT", "DOWNLOAD"} and a.record_count >= 50 for a in recent_accesses):
        has_bulk_export = True
        stages.append("Bulk Export")

    correlated_count = sum([
        has_unfamiliar_login,
        has_failed_attempts,
        has_conf_searches,
        has_repeated_api,
        has_bulk_export,
    ])

    pattern_str = " → ".join(stages) if stages else ""
    is_correlated_threat = correlated_count >= 3 or (has_unfamiliar_login and has_bulk_export)
    bonus_risk = 0.0
    if correlated_count >= 4:
        bonus_risk = 24.0
    elif correlated_count == 3:
        bonus_risk = 16.0
    elif is_correlated_threat:
        bonus_risk = 10.0

    if is_correlated_threat and pattern_str:
        existing = BehaviouralAnomaly.query.filter_by(
            actor_code=actor_code,
            anomaly_type="CORRELATED_SEQUENCE",
            sequence_pattern=pattern_str,
        ).first()
        if not existing:
            db.session.add(
                BehaviouralAnomaly(
                    anomaly_code=generate_code("SEQ", 8),
                    actor_type=actor_type,
                    actor_code=actor_code,
                    session_id=session.id if session else None,
                    anomaly_type="CORRELATED_SEQUENCE",
                    expected_value="Normal isolated operations",
                    current_value=f"{correlated_count} correlated risk stages",
                    deviation_text=pattern_str,
                    baseline_source="Sequence Correlation Engine",
                    baseline_version="seq-v1.0",
                    severity="HIGH" if correlated_count >= 4 else "MEDIUM",
                    sequence_pattern=pattern_str,
                    description=f"Multi-stage correlated behavioural sequence observed: {pattern_str}",
                    is_synthetic=is_synthetic,
                    timestamp=now,
                )
            )
            db.session.flush()

    return {
        "correlated_stages": stages,
        "stage_count": correlated_count,
        "sequence_pattern": pattern_str,
        "is_correlated_threat": is_correlated_threat,
        "sequence_risk_bonus": bonus_risk,
    }
