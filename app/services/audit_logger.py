"""Append-only audit logging service and structured log file writers."""
import json
import os
from flask import current_app, has_app_context
from app.extensions import db
from app.models.audit import AuditLog
from app.utils import generate_code, utcnow


def _append_log_file(subdir: str, filename: str, payload: dict) -> None:
    if not has_app_context():
        return
    base = current_app.config.get("LOGS_DIR")
    if not base:
        return
    folder = os.path.join(base, subdir)
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, filename)
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, default=str) + "\n")
    except OSError:
        pass


def record_audit(
    *,
    event_type: str,
    actor_type: str,
    actor_code: str,
    actor_role: str,
    action_details: str,
    session_code: str = "",
    resource_ref: str = "",
    document_id: int | None = None,
    matched_policy: str = "",
    risk_score: float | None = None,
    risk_level: str = "",
    security_decision: str = "",
    evidence_summary: str = "",
    processing_status: str = "RECORDED",
    is_synthetic: bool = False,
    commit: bool = True,
) -> AuditLog:
    """Create an immutable audit log record in SQLite and append to audit log file."""
    entry = AuditLog(
        event_id=generate_code("AUD", 10),
        event_type=event_type[:60],
        actor_type=actor_type[:20],
        actor_code=actor_code[:40],
        actor_role=actor_role[:40],
        session_code=(session_code or "")[:40],
        resource_ref=(resource_ref or "")[:80],
        document_id=document_id,
        action_details=action_details[:255],
        matched_policy=(matched_policy or "")[:160],
        risk_score=risk_score,
        risk_level=(risk_level or "")[:20],
        security_decision=(security_decision or "")[:30],
        evidence_summary=evidence_summary or "",
        processing_status=processing_status[:30],
        is_synthetic=is_synthetic,
        timestamp=utcnow(),
    )
    db.session.add(entry)
    if commit:
        db.session.commit()

    _append_log_file(
        "audit",
        "audit.jsonl",
        {
            "event_id": entry.event_id,
            "timestamp": entry.timestamp.isoformat(),
            "event_type": entry.event_type,
            "actor_type": entry.actor_type,
            "actor_code": entry.actor_code,
            "actor_role": entry.actor_role,
            "resource_ref": entry.resource_ref,
            "security_decision": entry.security_decision,
            "risk_score": entry.risk_score,
            "matched_policy": entry.matched_policy,
            "action_details": entry.action_details,
        },
    )
    return entry


def record_security_log(event: dict) -> None:
    """Write a security subsystem event to logs/security/security.jsonl."""
    payload = {"timestamp": utcnow().isoformat(), **event}
    _append_log_file("security", "security.jsonl", payload)


def record_app_log(level: str, message: str, context: dict | None = None) -> None:
    """Write an application operational event to logs/application/app.jsonl."""
    payload = {
        "timestamp": utcnow().isoformat(),
        "level": level,
        "message": message,
        "context": context or {},
    }
    _append_log_file("application", "app.jsonl", payload)
