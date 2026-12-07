"""KeystrokeBaseline and KeystrokeSample models (timing features only; no typed content stored)."""
from app.extensions import db
from app.utils import utcnow


class KeystrokeBaseline(db.Model):
    __tablename__ = "keystroke_baselines"

    id = db.Column(db.Integer, primary_key=True)
    actor_type = db.Column(db.String(20), nullable=False)
    actor_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    consent_given = db.Column(db.Boolean, nullable=False, default=True)
    sample_count = db.Column(db.Integer, nullable=False, default=0)
    avg_dwell_ms = db.Column(db.Float, nullable=False, default=0.0)
    median_dwell_ms = db.Column(db.Float, nullable=False, default=0.0)
    std_dwell_ms = db.Column(db.Float, nullable=False, default=0.0)
    avg_flight_ms = db.Column(db.Float, nullable=False, default=0.0)
    std_flight_ms = db.Column(db.Float, nullable=False, default=0.0)
    avg_iki_ms = db.Column(db.Float, nullable=False, default=0.0)
    avg_digraph_ms = db.Column(db.Float, nullable=False, default=0.0)
    avg_trigraph_ms = db.Column(db.Float, nullable=False, default=0.0)
    typing_speed_cpm = db.Column(db.Float, nullable=False, default=0.0)
    avg_pause_ms = db.Column(db.Float, nullable=False, default=0.0)
    backspace_rate = db.Column(db.Float, nullable=False, default=0.0)
    rhythm_consistency = db.Column(db.Float, nullable=False, default=0.0)
    timing_variability = db.Column(db.Float, nullable=False, default=0.0)
    baseline_version = db.Column(db.String(30), nullable=False, default="ks-v1.0")
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class KeystrokeSample(db.Model):
    __tablename__ = "keystroke_samples"

    id = db.Column(db.Integer, primary_key=True)
    sample_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    actor_type = db.Column(db.String(20), nullable=False)
    actor_code = db.Column(db.String(40), nullable=False, index=True)
    session_id = db.Column(db.Integer, db.ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True)
    consent_given = db.Column(db.Boolean, nullable=False, default=True)
    prompt_label = db.Column(db.String(80), nullable=False, default="Standard Banking Verification Phrase")
    char_count = db.Column(db.Integer, nullable=False, default=0)
    mean_dwell_ms = db.Column(db.Float, nullable=False)
    median_dwell_ms = db.Column(db.Float, nullable=False)
    std_dwell_ms = db.Column(db.Float, nullable=False)
    mean_flight_ms = db.Column(db.Float, nullable=False)
    std_flight_ms = db.Column(db.Float, nullable=False)
    mean_iki_ms = db.Column(db.Float, nullable=False)
    mean_digraph_ms = db.Column(db.Float, nullable=False, default=0.0)
    mean_trigraph_ms = db.Column(db.Float, nullable=False, default=0.0)
    typing_speed_cpm = db.Column(db.Float, nullable=False)
    avg_pause_ms = db.Column(db.Float, nullable=False, default=0.0)
    backspace_freq = db.Column(db.Float, nullable=False, default=0.0)
    rhythm_consistency = db.Column(db.Float, nullable=False)
    timing_variability = db.Column(db.Float, nullable=False)
    classification = db.Column(db.String(30), nullable=False, index=True)
    anomaly_reasons_json = db.Column(db.Text, nullable=False, default="[]")
    excluded_by_analyst = db.Column(db.Boolean, nullable=False, default=False)
    exclusion_reason = db.Column(db.String(255), nullable=False, default="")
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)
    timestamp = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)
