"""
Login Behaviour Monitor (UBA):
Tracks login events, device/location familiarity, working-hour status,
failed-attempt sequences, brute-force/credential-stuffing patterns, and progressive delays.
"""
from datetime import timedelta
from flask import current_app, has_app_context
from app.extensions import db
from app.models.behaviour import BehaviouralAnomaly
from app.models.session import LoginEvent
from app.services.alert_service import create_unified_alert
from app.services.baseline_engine import get_effective_baseline
from app.utils import generate_code, safe_json_dumps, safe_json_loads, utcnow


def is_within_working_hours(ts=None) -> bool:
    ts = ts or utcnow()
    start_h = current_app.config.get("WORK_HOURS_START", 8) if has_app_context() else 8
    end_h = current_app.config.get("WORK_HOURS_END", 20) if has_app_context() else 20
    return start_h <= ts.hour < end_h


def analyze_and_record_login(
    *,
    actor_type: str,
    actor_code: str,
    actor_role: str,
    success: bool,
    device_id: str,
    location: str,
    failure_reason: str = "",
    force_working_hours: bool | None = None,
    is_synthetic: bool = False,
) -> dict:
    """
    Evaluate login context against user/role baseline and persist LoginEvent + anomalies.
    """
    now = utcnow()
    working_hours = is_within_working_hours(now) if force_working_hours is None else force_working_hours

    baseline, baseline_source = get_effective_baseline(actor_code, actor_role)
    familiar_devices = set(safe_json_loads(baseline.familiar_devices_json, [])) if baseline else set()
    familiar_locations = set(safe_json_loads(baseline.familiar_locations_json, [])) if baseline else set()

    # If no baseline yet, check historical successful logins for this actor
    if not familiar_devices:
        prev_logins = (
            LoginEvent.query.filter_by(actor_code=actor_code, success=True)
            .order_by(LoginEvent.timestamp.desc())
            .limit(10)
            .all()
        )
        familiar_devices = {lg.device_id for lg in prev_logins}
        familiar_locations = {lg.location for lg in prev_logins}

    device_familiar = (not familiar_devices) or (device_id in familiar_devices)
    location_familiar = (not familiar_locations) or (location in familiar_locations)

    window_15m = now - timedelta(minutes=15)
    recent_failures = LoginEvent.query.filter(
        LoginEvent.actor_code == actor_code,
        LoginEvent.success.is_(False),
        LoginEvent.timestamp >= window_15m,
    ).count()

    last_login = (
        LoginEvent.query.filter_by(actor_code=actor_code)
        .order_by(LoginEvent.timestamp.desc())
        .first()
    )
    interval_sec = (now - last_login.timestamp).total_seconds() if last_login else None

    anomalies = []
    if not device_familiar:
        anomalies.append("NEW_DEVICE")
    if not location_familiar:
        anomalies.append("UNFAMILIAR_LOCATION")
    if not working_hours:
        anomalies.append("AFTER_HOURS_LOGIN")
    if not success and recent_failures >= 2:
        anomalies.append("REPEATED_FAILED_ATTEMPTS")
    if success and recent_failures >= 3:
        anomalies.append("SUCCESS_AFTER_MULTIPLE_FAILURES")
    if recent_failures >= 5:
        anomalies.append("BRUTE_FORCE_LIKE_ACTIVITY")

    # Check credential-stuffing pattern across accounts from same device in last 10m
    window_10m = now - timedelta(minutes=10)
    distinct_failed_users = (
        db.session.query(LoginEvent.actor_code)
        .filter(
            LoginEvent.device_id == device_id,
            LoginEvent.success.is_(False),
            LoginEvent.timestamp >= window_10m,
        )
        .distinct()
        .count()
    )
    if distinct_failed_users >= 3:
        anomalies.append("CREDENTIAL_STUFFING_PATTERN")

    login_rec = LoginEvent(
        actor_type=actor_type,
        actor_code=actor_code,
        actor_role=actor_role,
        success=success,
        failure_reason=failure_reason[:120],
        device_id=device_id[:80],
        device_familiar=device_familiar,
        location=location[:80],
        location_familiar=location_familiar,
        is_working_hours=working_hours,
        failed_count_recent=recent_failures + (0 if success else 1),
        login_interval_seconds=interval_sec,
        anomaly_flags_json=safe_json_dumps(anomalies),
        is_synthetic=is_synthetic,
        timestamp=now,
    )
    db.session.add(login_rec)
    db.session.flush()

    bl_version = baseline.baseline_version if baseline else "v1.0-proto"
    _flag_labels = {
        "NEW_DEVICE": ("Sign-In from Unfamiliar Device", f"User {actor_code} signed in from a new device ({device_id}).", "MEDIUM"),
        "UNFAMILIAR_LOCATION": ("Sign-In from Unfamiliar Location", f"User {actor_code} signed in from an unusual location ({location}).", "MEDIUM"),
        "SUCCESS_AFTER_MULTIPLE_FAILURES": ("Login After Repeated Failures", f"User {actor_code} succeeded after {login_rec.failed_count_recent} failed login attempts.", "HIGH"),
        "BRUTE_FORCE_LIKE_ACTIVITY": ("Repeated Failed Login Attempts", f"Multiple failed login attempts ({login_rec.failed_count_recent}) detected for {actor_code}.", "HIGH"),
        "CREDENTIAL_STUFFING_PATTERN": ("Suspicious Multi-Account Login Failures", f"Repeated failed login attempts across accounts from device {device_id}.", "CRITICAL"),
    }
    for flag in anomalies:
        if flag in _flag_labels:
            t_title, t_desc, t_sev = _flag_labels[flag]
            db.session.add(
                BehaviouralAnomaly(
                    anomaly_code=generate_code("ANOM", 8),
                    actor_type=actor_type,
                    actor_code=actor_code,
                    anomaly_type=flag,
                    expected_value="Familiar device/location & <3 failures",
                    current_value=f"device={device_id}, loc={location}, recent_failures={login_rec.failed_count_recent}",
                    deviation_text=t_desc,
                    baseline_source=baseline_source,
                    baseline_version=bl_version,
                    severity=t_sev,
                    description=t_desc,
                    is_synthetic=is_synthetic,
                    timestamp=now,
                )
            )
            if not is_synthetic:
                create_unified_alert(
                    category="User Behaviour",
                    alert_type=flag,
                    severity=t_sev,
                    actor_type=actor_type,
                    actor_code=actor_code,
                    affected_user=actor_code,
                    source=f"{device_id} ({location})",
                    action_taken="LOGGED & MONITORED",
                    title=t_title,
                    description=t_desc,
                    dedupe_key=f"UBA:{flag}:{actor_code}:{device_id}",
                    is_synthetic=is_synthetic,
                )

    db.session.flush()
    return {
        "login_event": login_rec,
        "anomalies": anomalies,
        "device_familiar": device_familiar,
        "location_familiar": location_familiar,
        "is_working_hours": working_hours,
        "recent_failures": login_rec.failed_count_recent,
        "baseline_source": baseline_source,
        "baseline_version": bl_version,
    }
