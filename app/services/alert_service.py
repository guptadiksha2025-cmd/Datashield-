"""
Centralized Security Alert Service.
Routes all Prompt Injection, Honey Token, Firewall, and User Behaviour detections into
the unified SecurityAlert table with deduplication and plain-English descriptions.
"""
from datetime import timedelta
from app.extensions import db
from app.models.security import SecurityAlert
from app.services.notification_service import notify_admins
from app.utils import generate_code, utcnow

CATEGORY_MAP = {
    "PROMPT_INJECTION": "Prompt Injection",
    "AI_GATEWAY_REJECTION": "Prompt Injection",
    "LINE_CLASSIFIER_PI": "Prompt Injection",
    "HONEY_TOKEN_ACCESS": "Honey Token",
    "HONEYTOKEN_TRIGGERED": "Honey Token",
    "DLP_SELECTION_COPY_LOCK": "Honey Token",
    "UNAUTHORIZED_DATASET_ACCESS": "Firewall",
    "RATE_LIMIT_VIOLATION": "Firewall",
    "UNAUTHORIZED_ACCESS": "Firewall",
    "HIGH_RISK_EXPORT": "Firewall",
    "CRITICAL_RISK_EVENT": "Firewall",
    "FIREWALL_BLOCK": "Firewall",
    "AUTH_LOCKOUT": "User Behaviour",
    "UBA_ANOMALY": "User Behaviour",
    "SUSPICIOUS_LOGIN": "User Behaviour",
    "KEYSTROKE_DEVIATION": "User Behaviour",
}


def resolve_alert_category(alert_type: str, explicit_category: str = "") -> str:
    if explicit_category in {"Prompt Injection", "Honey Token", "Firewall", "User Behaviour"}:
        return explicit_category
    key = (alert_type or "").upper()
    if key in CATEGORY_MAP:
        return CATEGORY_MAP[key]
    if "HONEY" in key or "CANARY" in key:
        return "Honey Token"
    if "PROMPT" in key or "INJECTION" in key or "AI_GATEWAY" in key:
        return "Prompt Injection"
    if "UBA" in key or "LOGIN" in key or "KEYSTROKE" in key or "BEHAVIOUR" in key or "AUTH" in key:
        return "User Behaviour"
    return "Firewall"


def create_unified_alert(
    *,
    category: str = "",
    alert_type: str,
    severity: str = "HIGH",
    actor_type: str = "SYSTEM",
    actor_code: str = "SYSTEM",
    affected_user: str = "",
    session_id: int | None = None,
    session_code: str = "",
    document_id: int | None = None,
    risk_assessment_id: int | None = None,
    source: str = "",
    action_taken: str = "",
    title: str,
    description: str,
    dedupe_key: str = "",
    is_synthetic: bool = False,
    notify_admin: bool = False,
) -> SecurityAlert:
    """Create a unified SecurityAlert while avoiding duplicate OPEN alerts within 60 seconds."""
    now = utcnow()
    canonical_cat = resolve_alert_category(alert_type, category)
    sev = (severity or "HIGH").upper()
    if sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        sev = "MEDIUM"

    key = dedupe_key or f"{canonical_cat}:{alert_type}:{actor_code}:{title[:60]}"
    cutoff = now - timedelta(seconds=60)
    existing = (
        SecurityAlert.query.filter(
            SecurityAlert.dedupe_key == key,
            SecurityAlert.status == "OPEN",
            SecurityAlert.created_at >= cutoff,
        )
        .order_by(SecurityAlert.created_at.desc())
        .first()
    )
    if existing:
        return existing

    alert = SecurityAlert(
        alert_code=generate_code("ALT", 8),
        category=canonical_cat,
        alert_type=alert_type[:60],
        severity=sev,
        actor_type=actor_type[:20],
        actor_code=actor_code[:40],
        affected_user=(affected_user or actor_code)[:120],
        session_code=session_code[:40],
        source=source[:120],
        action_taken=action_taken[:80],
        dedupe_key=key[:120],
        session_id=session_id,
        document_id=document_id,
        risk_assessment_id=risk_assessment_id,
        title=title[:180],
        description=description,
        status="OPEN",
        is_synthetic=is_synthetic,
        created_at=now,
    )
    db.session.add(alert)
    db.session.flush()

    if notify_admin or sev == "CRITICAL":
        notify_admins(
            category=canonical_cat,
            title=alert.title,
            message=description[:400],
            severity=sev,
            related_ref=alert.alert_code,
            is_synthetic=is_synthetic,
        )
    return alert
