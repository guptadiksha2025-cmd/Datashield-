"""RiskAssessment and RiskContribution explainable risk models."""
from app.extensions import db
from app.utils import utcnow


class RiskAssessment(db.Model):
    __tablename__ = "risk_assessments"

    id = db.Column(db.Integer, primary_key=True)
    assessment_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    actor_type = db.Column(db.String(20), nullable=False)
    actor_code = db.Column(db.String(40), nullable=False, index=True)
    actor_role = db.Column(db.String(40), nullable=False)
    session_id = db.Column(db.Integer, db.ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True)
    resource_id = db.Column(db.Integer, db.ForeignKey("resources.id", ondelete="SET NULL"), nullable=True)
    document_id = db.Column(db.Integer, db.ForeignKey("documents.id", ondelete="SET NULL"), nullable=True)
    firewall_event_id = db.Column(db.Integer, db.ForeignKey("firewall_events.id", ondelete="SET NULL"), nullable=True)
    baseline_version = db.Column(db.String(40), nullable=False, default="v1.0-proto")
    matched_policy_summary = db.Column(db.String(255), nullable=False, default="")
    risk_inputs_json = db.Column(db.Text, nullable=False, default="{}")
    risk_score = db.Column(db.Float, nullable=False, index=True)
    risk_level = db.Column(db.String(20), nullable=False, index=True)
    recommended_action = db.Column(db.String(30), nullable=False, index=True)
    hard_override_applied = db.Column(db.Boolean, nullable=False, default=False)
    explanation_text = db.Column(db.Text, nullable=False)
    explanation_structured_json = db.Column(db.Text, nullable=False, default="{}")
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)
    timestamp = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)

    contributions = db.relationship("RiskContribution", back_populates="risk_assessment", cascade="all, delete-orphan")


class RiskContribution(db.Model):
    __tablename__ = "risk_contributions"

    id = db.Column(db.Integer, primary_key=True)
    risk_assessment_id = db.Column(db.Integer, db.ForeignKey("risk_assessments.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_id = db.Column(db.String(30), nullable=False)
    feature_name = db.Column(db.String(100), nullable=False)
    trigger_condition = db.Column(db.String(160), nullable=False)
    prototype_weight = db.Column(db.Float, nullable=False)
    observed_evidence = db.Column(db.String(255), nullable=False)
    risk_contribution = db.Column(db.Float, nullable=False)
    direction = db.Column(db.String(20), nullable=False, default="INCREASE")  # INCREASE, DECREASE, CONTEXT
    explanation = db.Column(db.String(255), nullable=False)

    risk_assessment = db.relationship("RiskAssessment", back_populates="contributions")
