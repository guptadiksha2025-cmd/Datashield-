"""BehaviouralBaseline and BehaviouralAnomaly UBA models."""
from app.extensions import db
from app.utils import utcnow


class BehaviouralBaseline(db.Model):
    __tablename__ = "behavioural_baselines"

    id = db.Column(db.Integer, primary_key=True)
    scope_type = db.Column(db.String(20), nullable=False, index=True)  # INDIVIDUAL, ROLE
    actor_code = db.Column(db.String(40), nullable=True, index=True)
    role_code = db.Column(db.String(40), nullable=False, index=True)
    baseline_version = db.Column(db.String(30), nullable=False, default="v1.0-proto")
    sample_count = db.Column(db.Integer, nullable=False, default=0)
    mean_session_duration = db.Column(db.Float, nullable=False, default=900.0)
    median_session_duration = db.Column(db.Float, nullable=False, default=840.0)
    std_session_duration = db.Column(db.Float, nullable=False, default=300.0)
    mad_session_duration = db.Column(db.Float, nullable=False, default=200.0)
    mean_api_freq = db.Column(db.Float, nullable=False, default=12.0)
    std_api_freq = db.Column(db.Float, nullable=False, default=5.0)
    mean_download_volume = db.Column(db.Float, nullable=False, default=20.0)
    std_download_volume = db.Column(db.Float, nullable=False, default=15.0)
    mean_export_freq = db.Column(db.Float, nullable=False, default=2.0)
    typical_hours_json = db.Column(db.Text, nullable=False, default="[8,9,10,11,12,13,14,15,16,17,18,19]")
    typical_days_json = db.Column(db.Text, nullable=False, default="[0,1,2,3,4]")
    familiar_devices_json = db.Column(db.Text, nullable=False, default="[]")
    familiar_locations_json = db.Column(db.Text, nullable=False, default="[]")
    common_resources_json = db.Column(db.Text, nullable=False, default="[]")
    normal_destinations_json = db.Column(db.Text, nullable=False, default='["INTERNAL_PORTAL"]')
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class BehaviouralAnomaly(db.Model):
    __tablename__ = "behavioural_anomalies"

    id = db.Column(db.Integer, primary_key=True)
    anomaly_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    actor_type = db.Column(db.String(20), nullable=False)
    actor_code = db.Column(db.String(40), nullable=False, index=True)
    session_id = db.Column(db.Integer, db.ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True)
    anomaly_type = db.Column(db.String(60), nullable=False, index=True)
    expected_value = db.Column(db.String(120), nullable=False)
    current_value = db.Column(db.String(120), nullable=False)
    deviation_text = db.Column(db.String(180), nullable=False)
    baseline_source = db.Column(db.String(100), nullable=False)
    baseline_version = db.Column(db.String(30), nullable=False)
    severity = db.Column(db.String(20), nullable=False, default="MEDIUM")
    sequence_pattern = db.Column(db.String(255), nullable=False, default="")
    description = db.Column(db.Text, nullable=False, default="")
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)
    timestamp = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)
