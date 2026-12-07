"""SecurityScan, PromptInjectionFinding, SensitivityFinding, SecurityAlert, and HoneyToken models."""
from app.extensions import db
from app.utils import utcnow


class SecurityScan(db.Model):
    __tablename__ = "security_scans"

    id = db.Column(db.Integer, primary_key=True)
    scan_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    document_id = db.Column(db.Integer, db.ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_version = db.Column(db.Integer, nullable=False, default=1)
    status = db.Column(db.String(30), nullable=False, default="SCANNING")  # SCANNING, COMPLETED, FAILED
    prompt_injection_risk = db.Column(db.Float, nullable=False, default=0.0)
    sensitivity_risk = db.Column(db.Float, nullable=False, default=0.0)
    context_intent_classification = db.Column(db.String(40), nullable=False, default="BENIGN / INFORMATIONAL")
    overall_decision = db.Column(db.String(30), nullable=False, default="PENDING")
    fail_closed_triggered = db.Column(db.Boolean, nullable=False, default=False)
    summary = db.Column(db.Text, nullable=False, default="")
    started_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    completed_at = db.Column(db.DateTime, nullable=True)

    document = db.relationship("Document", back_populates="scans")
    pi_findings = db.relationship("PromptInjectionFinding", back_populates="scan", cascade="all, delete-orphan")
    sensitivity_findings = db.relationship("SensitivityFinding", back_populates="scan", cascade="all, delete-orphan")


class PromptInjectionFinding(db.Model):
    __tablename__ = "prompt_injection_findings"

    id = db.Column(db.Integer, primary_key=True)
    finding_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("security_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    document_id = db.Column(db.Integer, db.ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True)
    category = db.Column(db.String(10), nullable=False, index=True)  # A..H
    category_label = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(20), nullable=False, index=True)  # LOW, MEDIUM, HIGH, CRITICAL
    detection_method = db.Column(db.String(60), nullable=False)
    confidence = db.Column(db.Float, nullable=False, default=0.0)
    evidence_snippet = db.Column(db.String(500), nullable=False, default="")
    source_location = db.Column(db.String(120), nullable=False, default="Document Body")
    reason = db.Column(db.Text, nullable=False, default="")
    classification = db.Column(db.String(40), nullable=False, default="SUSPICIOUS / UNCERTAIN")
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    scan = db.relationship("SecurityScan", back_populates="pi_findings")


class SensitivityFinding(db.Model):
    __tablename__ = "sensitivity_findings"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("security_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    document_id = db.Column(db.Integer, db.ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True)
    entity_type = db.Column(db.String(40), nullable=False, index=True)
    masked_value = db.Column(db.String(120), nullable=False)
    context_label = db.Column(db.String(80), nullable=False, default="Financial Record")
    source_location = db.Column(db.String(120), nullable=False, default="Document Body")
    sensitivity_level = db.Column(db.String(30), nullable=False, default="CONFIDENTIAL")
    is_legitimate_financial_context = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    scan = db.relationship("SecurityScan", back_populates="sensitivity_findings")


class SecurityAlert(db.Model):
    __tablename__ = "security_alerts"

    id = db.Column(db.Integer, primary_key=True)
    alert_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    category = db.Column(db.String(40), nullable=False, default="Firewall", index=True)  # Prompt Injection, Honey Token, Firewall, User Behaviour
    alert_type = db.Column(db.String(60), nullable=False, index=True)
    severity = db.Column(db.String(20), nullable=False, index=True)  # CRITICAL, HIGH, MEDIUM, LOW
    actor_type = db.Column(db.String(20), nullable=False, default="SYSTEM")
    actor_code = db.Column(db.String(40), nullable=False, index=True)
    affected_user = db.Column(db.String(120), nullable=False, default="")
    session_code = db.Column(db.String(40), nullable=False, default="")
    source = db.Column(db.String(120), nullable=False, default="")
    action_taken = db.Column(db.String(80), nullable=False, default="")
    dedupe_key = db.Column(db.String(120), nullable=True, index=True)
    session_id = db.Column(db.Integer, db.ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True)
    document_id = db.Column(db.Integer, db.ForeignKey("documents.id", ondelete="SET NULL"), nullable=True)
    risk_assessment_id = db.Column(db.Integer, db.ForeignKey("risk_assessments.id", ondelete="SET NULL"), nullable=True)
    title = db.Column(db.String(180), nullable=False)
    description = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), nullable=False, default="OPEN", index=True)  # OPEN, REVIEWED, RESOLVED
    reviewer_code = db.Column(db.String(40), nullable=True)
    review_notes = db.Column(db.String(255), nullable=False, default="")
    reviewed_at = db.Column(db.DateTime, nullable=True)
    resolved_at = db.Column(db.DateTime, nullable=True)
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)


class HoneyToken(db.Model):
    __tablename__ = "honey_tokens"

    id = db.Column(db.Integer, primary_key=True)
    token_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    token_type = db.Column(db.String(40), nullable=False)  # FAKE_CREDENTIAL, FAKE_DOCUMENT, FAKE_DB_RECORD, FAKE_API_KEY
    decoy_label = db.Column(db.String(150), nullable=False)
    decoy_identifier = db.Column(db.String(120), unique=True, nullable=False, index=True)
    description = db.Column(db.String(255), nullable=False, default="")
    trigger_count = db.Column(db.Integer, nullable=False, default=0)
    last_triggered_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class HoneyTokenEvent(db.Model):
    __tablename__ = "honey_token_events"

    id = db.Column(db.Integer, primary_key=True)
    honey_token_id = db.Column(db.Integer, db.ForeignKey("honey_tokens.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_type = db.Column(db.String(20), nullable=False)
    actor_code = db.Column(db.String(40), nullable=False, index=True)
    session_id = db.Column(db.Integer, db.ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True)
    device_id = db.Column(db.String(80), nullable=False, default="unknown")
    location = db.Column(db.String(80), nullable=False, default="unknown")
    access_context = db.Column(db.String(255), nullable=False, default="")
    timestamp = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)

    honey_token = db.relationship("HoneyToken", lazy="joined")
