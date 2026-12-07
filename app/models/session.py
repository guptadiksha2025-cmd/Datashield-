"""LoginEvent, Session, and DataAccessEvent monitoring models."""
from app.extensions import db
from app.utils import utcnow


class LoginEvent(db.Model):
    __tablename__ = "login_events"

    id = db.Column(db.Integer, primary_key=True)
    actor_type = db.Column(db.String(20), nullable=False, index=True)
    actor_code = db.Column(db.String(40), nullable=False, index=True)
    actor_role = db.Column(db.String(40), nullable=False)
    success = db.Column(db.Boolean, nullable=False, index=True)
    failure_reason = db.Column(db.String(120), nullable=False, default="")
    device_id = db.Column(db.String(80), nullable=False, default="DEV_DEFAULT")
    device_familiar = db.Column(db.Boolean, nullable=False, default=True)
    location = db.Column(db.String(80), nullable=False, default="Mumbai-HQ")
    location_familiar = db.Column(db.Boolean, nullable=False, default=True)
    is_working_hours = db.Column(db.Boolean, nullable=False, default=True)
    failed_count_recent = db.Column(db.Integer, nullable=False, default=0)
    login_interval_seconds = db.Column(db.Float, nullable=True)
    anomaly_flags_json = db.Column(db.Text, nullable=False, default="[]")
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)
    timestamp = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)


class Session(db.Model):
    __tablename__ = "sessions"

    id = db.Column(db.Integer, primary_key=True)
    session_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    actor_type = db.Column(db.String(20), nullable=False, index=True)
    actor_code = db.Column(db.String(40), nullable=False, index=True)
    actor_role = db.Column(db.String(40), nullable=False)
    device_id = db.Column(db.String(80), nullable=False, default="DEV_DEFAULT")
    location = db.Column(db.String(80), nullable=False, default="Mumbai-HQ")
    started_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    last_activity_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    ended_at = db.Column(db.DateTime, nullable=True)
    duration_seconds = db.Column(db.Integer, nullable=False, default=0)
    action_count = db.Column(db.Integer, nullable=False, default=0)
    api_query_count = db.Column(db.Integer, nullable=False, default=0)
    search_count = db.Column(db.Integer, nullable=False, default=0)
    download_count = db.Column(db.Integer, nullable=False, default=0)
    copy_count = db.Column(db.Integer, nullable=False, default=0)
    export_count = db.Column(db.Integer, nullable=False, default=0)
    is_active = db.Column(db.Boolean, nullable=False, default=True, index=True)
    terminated_reason = db.Column(db.String(120), nullable=False, default="")
    anomaly_score = db.Column(db.Float, nullable=False, default=0.0)
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)


class DataAccessEvent(db.Model):
    __tablename__ = "data_access_events"

    id = db.Column(db.Integer, primary_key=True)
    actor_type = db.Column(db.String(20), nullable=False)
    actor_code = db.Column(db.String(40), nullable=False, index=True)
    actor_role = db.Column(db.String(40), nullable=False)
    session_id = db.Column(db.Integer, db.ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    resource_id = db.Column(db.Integer, db.ForeignKey("resources.id", ondelete="SET NULL"), nullable=True)
    resource_type = db.Column(db.String(50), nullable=False)
    resource_ref = db.Column(db.String(80), nullable=False, default="")
    resource_sensitivity = db.Column(db.String(30), nullable=False, default="CONFIDENTIAL")
    action = db.Column(db.String(30), nullable=False, index=True)  # VIEW, SEARCH, API_QUERY, DOWNLOAD, COPY, EXPORT, UPDATE, DELETE
    record_count = db.Column(db.Integer, nullable=False, default=1)
    destination = db.Column(db.String(80), nullable=False, default="INTERNAL_PORTAL")
    permission_granted = db.Column(db.Boolean, nullable=False, default=True)
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)
    timestamp = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)
