"""
Financial Data Access Monitoring & Honey-Token Detection Service.
"""
from app.extensions import db
from app.models.security import HoneyToken, HoneyTokenEvent
from app.models.session import DataAccessEvent, Session
from app.services.alert_service import create_unified_alert
from app.utils import utcnow


def record_data_access(
    *,
    actor_type: str,
    actor_code: str,
    actor_role: str,
    session_id: int | None,
    resource_id: int | None,
    resource_type: str,
    resource_ref: str,
    resource_sensitivity: str,
    action: str,
    record_count: int = 1,
    destination: str = "INTERNAL_PORTAL",
    permission_granted: bool = True,
    is_synthetic: bool = False,
) -> DataAccessEvent:
    ev = DataAccessEvent(
        actor_type=actor_type,
        actor_code=actor_code,
        actor_role=actor_role,
        session_id=session_id,
        resource_id=resource_id,
        resource_type=resource_type[:50],
        resource_ref=resource_ref[:80],
        resource_sensitivity=resource_sensitivity[:30],
        action=action.upper()[:30],
        record_count=record_count,
        destination=destination[:80],
        permission_granted=permission_granted,
        is_synthetic=is_synthetic,
        timestamp=utcnow(),
    )
    db.session.add(ev)
    db.session.flush()
    return ev


def check_and_trigger_honey_token(
    *,
    decoy_identifier: str,
    actor_type: str,
    actor_code: str,
    session_id: int | None = None,
    device_id: str = "web-browser",
    location: str = "Unknown",
    access_context: str = "",
) -> HoneyTokenEvent | None:
    """
    Detect access to a decoy honey-token (fake credential, document, DB record, or API key).
    Logs HoneyTokenEvent and creates an investigative SecurityAlert (never treated as automatic
    proof of malicious intent without correlation).
    """
    token = HoneyToken.query.filter_by(decoy_identifier=decoy_identifier).first()
    if not token:
        return None

    now = utcnow()
    token.trigger_count += 1
    token.last_triggered_at = now

    ht_event = HoneyTokenEvent(
        honey_token_id=token.id,
        actor_type=actor_type,
        actor_code=actor_code,
        session_id=session_id,
        device_id=device_id[:80],
        location=location[:80],
        access_context=access_context[:255],
        timestamp=now,
    )
    db.session.add(ht_event)
    db.session.flush()

    sess_obj = db.session.get(Session, session_id) if session_id else None
    create_unified_alert(
        category="Honey Token",
        alert_type="HONEY_TOKEN_ACCESS",
        severity="HIGH",
        actor_type=actor_type,
        actor_code=actor_code,
        affected_user=actor_code,
        session_id=session_id,
        session_code=sess_obj.session_code if sess_obj else "",
        source=f"Decoy: {token.decoy_identifier}",
        action_taken="LOGGED & FLAGGED",
        title=f"Honey Token Triggered: {token.decoy_label}",
        description=(
            f"User {actor_code} accessed decoy honey token '{token.decoy_identifier}' ({token.token_type}). "
            f"Reason: {access_context or 'Monitored decoy resource was queried.'}"
        ),
        dedupe_key=f"HT:{actor_code}:{token.decoy_identifier}",
        notify_admin=True,
    )
    db.session.flush()
    return ht_event
