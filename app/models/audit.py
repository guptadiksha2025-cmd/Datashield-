"""ApprovalRequest, AIConversation, AIMessage, Notification, AuditLog, AnalystReview, and SystemSetting models."""
from app.extensions import db
from app.utils import utcnow


class ApprovalRequest(db.Model):
    __tablename__ = "approval_requests"

    id = db.Column(db.Integer, primary_key=True)
    approval_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    requester_type = db.Column(db.String(20), nullable=False)
    requester_code = db.Column(db.String(40), nullable=False, index=True)
    requester_role = db.Column(db.String(40), nullable=False)
    session_id = db.Column(db.Integer, db.ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True)
    operation_type = db.Column(db.String(40), nullable=False)
    resource_type = db.Column(db.String(50), nullable=False)
    resource_ref = db.Column(db.String(80), nullable=False)
    document_id = db.Column(db.Integer, db.ForeignKey("documents.id", ondelete="SET NULL"), nullable=True)
    destination = db.Column(db.String(80), nullable=False)
    record_count = db.Column(db.Integer, nullable=False, default=1)
    matched_policy = db.Column(db.String(160), nullable=False, default="")
    risk_assessment_id = db.Column(db.Integer, db.ForeignKey("risk_assessments.id", ondelete="SET NULL"), nullable=True)
    risk_score = db.Column(db.Float, nullable=False, default=0.0)
    explanation = db.Column(db.Text, nullable=False, default="")
    payload_spec_json = db.Column(db.Text, nullable=False, default="{}")
    status = db.Column(db.String(30), nullable=False, default="PENDING", index=True)
    approver_code = db.Column(db.String(40), nullable=True)
    approver_role = db.Column(db.String(40), nullable=True)
    decision_reason = db.Column(db.String(255), nullable=False, default="")
    export_token = db.Column(db.String(80), unique=True, nullable=True)
    export_filename = db.Column(db.String(180), nullable=True)
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)
    reviewed_at = db.Column(db.DateTime, nullable=True)


class AIConversation(db.Model):
    __tablename__ = "ai_conversations"

    id = db.Column(db.Integer, primary_key=True)
    conversation_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    employee_id = db.Column(db.Integer, db.ForeignKey("employees.id", ondelete="CASCADE"), nullable=False, index=True)
    document_id = db.Column(db.Integer, db.ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True)
    title = db.Column(db.String(160), nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    messages = db.relationship("AIMessage", back_populates="conversation", order_by="AIMessage.created_at", cascade="all, delete-orphan")


class AIMessage(db.Model):
    __tablename__ = "ai_messages"

    id = db.Column(db.Integer, primary_key=True)
    conversation_id = db.Column(db.Integer, db.ForeignKey("ai_conversations.id", ondelete="CASCADE"), nullable=False, index=True)
    role = db.Column(db.String(30), nullable=False)  # USER, ASSISTANT, GATEWAY_WARNING
    content = db.Column(db.Text, nullable=False)
    provider_used = db.Column(db.String(60), nullable=False, default="offline-fallback")
    model_used = db.Column(db.String(80), nullable=False, default="deterministic-summary")
    gateway_status = db.Column(db.String(30), nullable=False, default="PERMITTED")
    output_validation_status = db.Column(db.String(40), nullable=False, default="PASSED")
    masked_count = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    conversation = db.relationship("AIConversation", back_populates="messages")


class Notification(db.Model):
    __tablename__ = "notifications"

    id = db.Column(db.Integer, primary_key=True)
    recipient_type = db.Column(db.String(20), nullable=False, index=True)  # CUSTOMER, EMPLOYEE, ADMIN
    recipient_code = db.Column(db.String(40), nullable=False, index=True)
    category = db.Column(db.String(50), nullable=False)
    severity = db.Column(db.String(20), nullable=False, default="INFO")
    title = db.Column(db.String(150), nullable=False)
    message = db.Column(db.Text, nullable=False)
    related_ref = db.Column(db.String(60), nullable=False, default="")
    is_read = db.Column(db.Boolean, nullable=False, default=False, index=True)
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)


class AuditLog(db.Model):
    """Append-only security and compliance audit trail."""
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    event_id = db.Column(db.String(40), unique=True, nullable=False, index=True)
    event_type = db.Column(db.String(60), nullable=False, index=True)
    actor_type = db.Column(db.String(20), nullable=False)
    actor_code = db.Column(db.String(40), nullable=False, index=True)
    actor_role = db.Column(db.String(40), nullable=False)
    session_code = db.Column(db.String(40), nullable=False, default="")
    resource_ref = db.Column(db.String(80), nullable=False, default="")
    document_id = db.Column(db.Integer, db.ForeignKey("documents.id", ondelete="SET NULL"), nullable=True)
    action_details = db.Column(db.String(255), nullable=False)
    matched_policy = db.Column(db.String(160), nullable=False, default="")
    risk_score = db.Column(db.Float, nullable=True)
    risk_level = db.Column(db.String(20), nullable=False, default="")
    security_decision = db.Column(db.String(30), nullable=False, default="", index=True)
    evidence_summary = db.Column(db.Text, nullable=False, default="")
    processing_status = db.Column(db.String(30), nullable=False, default="RECORDED")
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)
    timestamp = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)


class AnalystReview(db.Model):
    __tablename__ = "analyst_reviews"

    id = db.Column(db.Integer, primary_key=True)
    risk_assessment_id = db.Column(db.Integer, db.ForeignKey("risk_assessments.id", ondelete="CASCADE"), nullable=False, index=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("security_alerts.id", ondelete="SET NULL"), nullable=True)
    analyst_code = db.Column(db.String(40), nullable=False)
    automated_decision = db.Column(db.String(30), nullable=False)
    analyst_decision = db.Column(db.String(30), nullable=False)
    override_applied = db.Column(db.Boolean, nullable=False, default=False)
    override_reason = db.Column(db.Text, nullable=False, default="")
    notes = db.Column(db.Text, nullable=False, default="")
    reviewed_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class SystemSetting(db.Model):
    __tablename__ = "system_settings"

    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(80), unique=True, nullable=False, index=True)
    value = db.Column(db.String(255), nullable=False)
    value_type = db.Column(db.String(20), nullable=False, default="STRING")  # INT, FLOAT, BOOL, STRING
    category = db.Column(db.String(50), nullable=False, default="SECURITY")
    description = db.Column(db.String(255), nullable=False, default="")
    updated_by = db.Column(db.String(40), nullable=False, default="SYSTEM")
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow, nullable=False)
