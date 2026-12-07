"""FirewallPolicy, ApplicationFirewallEvent, PolicyEvaluationResult, and APIRequest models."""
from app.extensions import db
from app.utils import utcnow


class FirewallPolicy(db.Model):
    __tablename__ = "firewall_policies"

    id = db.Column(db.Integer, primary_key=True)
    policy_number = db.Column(db.Integer, unique=True, nullable=False, index=True)  # 1..12
    policy_code = db.Column(db.String(32), unique=True, nullable=False, index=True)
    name = db.Column(db.String(140), nullable=False)
    description = db.Column(db.Text, nullable=False)
    priority = db.Column(db.Integer, nullable=False, index=True)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    user_roles_json = db.Column(db.Text, nullable=False, default="[]")
    required_permissions_json = db.Column(db.Text, nullable=False, default="[]")
    sensitivity_levels_json = db.Column(db.Text, nullable=False, default="[]")
    operations_json = db.Column(db.Text, nullable=False, default="[]")
    destination_rules_json = db.Column(db.Text, nullable=False, default="{}")
    max_record_count = db.Column(db.Integer, nullable=True)
    time_window_json = db.Column(db.Text, nullable=False, default="{}")
    matching_logic = db.Column(db.String(120), nullable=False, default="ALL_CONDITIONS")
    action = db.Column(db.String(30), nullable=False, default="WARN")
    is_mandatory = db.Column(db.Boolean, nullable=False, default=False)
    version = db.Column(db.Integer, nullable=False, default=1)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class APIRequest(db.Model):
    __tablename__ = "api_requests"

    id = db.Column(db.Integer, primary_key=True)
    request_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    actor_type = db.Column(db.String(20), nullable=False)
    actor_code = db.Column(db.String(40), nullable=False, index=True)
    session_id = db.Column(db.Integer, db.ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    endpoint = db.Column(db.String(160), nullable=False, index=True)
    method = db.Column(db.String(10), nullable=False)
    ip_or_source = db.Column(db.String(80), nullable=False, default="127.0.0.1")
    device_id = db.Column(db.String(80), nullable=False, default="web-browser")
    status_code = db.Column(db.Integer, nullable=False, default=200)
    rate_limited = db.Column(db.Boolean, nullable=False, default=False)
    timestamp = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)


class ApplicationFirewallEvent(db.Model):
    __tablename__ = "firewall_events"

    id = db.Column(db.Integer, primary_key=True)
    event_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    api_request_id = db.Column(db.Integer, db.ForeignKey("api_requests.id", ondelete="SET NULL"), nullable=True)
    actor_type = db.Column(db.String(20), nullable=False)
    actor_code = db.Column(db.String(40), nullable=False, index=True)
    actor_role = db.Column(db.String(40), nullable=False)
    session_id = db.Column(db.Integer, db.ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True)
    endpoint = db.Column(db.String(160), nullable=False)
    method = db.Column(db.String(10), nullable=False, default="GET")
    resource_id = db.Column(db.Integer, db.ForeignKey("resources.id", ondelete="SET NULL"), nullable=True)
    resource_type = db.Column(db.String(50), nullable=False)
    resource_sensitivity = db.Column(db.String(30), nullable=False)
    operation = db.Column(db.String(40), nullable=False)
    destination = db.Column(db.String(80), nullable=False, default="INTERNAL_PORTAL")
    record_count = db.Column(db.Integer, nullable=False, default=1)
    decision = db.Column(db.String(30), nullable=False, index=True)
    matched_policy_codes_json = db.Column(db.Text, nullable=False, default="[]")
    risk_score = db.Column(db.Float, nullable=False, default=0.0)
    reason = db.Column(db.Text, nullable=False, default="")
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)
    timestamp = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)

    policy_results = db.relationship("PolicyEvaluationResult", back_populates="firewall_event", cascade="all, delete-orphan")


class PolicyEvaluationResult(db.Model):
    __tablename__ = "policy_evaluation_results"

    id = db.Column(db.Integer, primary_key=True)
    firewall_event_id = db.Column(db.Integer, db.ForeignKey("firewall_events.id", ondelete="CASCADE"), nullable=False, index=True)
    policy_id = db.Column(db.Integer, db.ForeignKey("firewall_policies.id", ondelete="CASCADE"), nullable=False, index=True)
    matched = db.Column(db.Boolean, nullable=False)
    action = db.Column(db.String(30), nullable=False)
    reason = db.Column(db.String(255), nullable=False, default="")
    evaluated_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    firewall_event = db.relationship("ApplicationFirewallEvent", back_populates="policy_results")
    policy = db.relationship("FirewallPolicy", lazy="joined")
