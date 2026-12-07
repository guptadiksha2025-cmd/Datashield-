"""
Behavioural Baseline Engine (Individual & Role-Level).
Calculates mean, median, standard deviation, and MAD from clean historical activity.
Never trains baselines using suspicious/anomalous events.
"""
import statistics
from app.models.behaviour import BehaviouralBaseline
from app.models.session import Session
from app.extensions import db
from app.utils import safe_json_loads, safe_json_dumps, utcnow


def get_effective_baseline(actor_code: str, role_code: str) -> tuple[BehaviouralBaseline | None, str]:
    """
    Return the individual baseline if sufficient history exists (>= 3 sessions);
    otherwise fall back to the role-level baseline with an explicit status label.
    """
    ind = BehaviouralBaseline.query.filter_by(
        scope_type="INDIVIDUAL", actor_code=actor_code
    ).first()
    if ind and ind.sample_count >= 3:
        return ind, f"Individual baseline ({ind.sample_count} clean samples)"

    role_bl = BehaviouralBaseline.query.filter_by(
        scope_type="ROLE", role_code=role_code
    ).first()
    if role_bl:
        return role_bl, "Role-level baseline used – insufficient individual history."

    return None, "No baseline established yet."


def recompute_individual_baseline(actor_code: str, role_code: str) -> BehaviouralBaseline | None:
    """
    Recompute an individual's baseline strictly from clean sessions (anomaly_score < 30).
    """
    clean_sessions = (
        Session.query.filter(
            Session.actor_code == actor_code,
            Session.anomaly_score < 30.0,
            Session.action_count > 0,
        )
        .order_by(Session.started_at.desc())
        .limit(50)
        .all()
    )
    if len(clean_sessions) < 3:
        return None

    durations = [float(s.duration_seconds or 300) for s in clean_sessions]
    api_freqs = [float(s.api_query_count or 1) for s in clean_sessions]
    dl_vols = [float(s.download_count or 0) for s in clean_sessions]
    exp_freqs = [float(s.export_count or 0) for s in clean_sessions]

    med_dur = statistics.median(durations)
    mad_dur = statistics.median([abs(d - med_dur) for d in durations]) or 60.0

    devices = sorted({s.device_id for s in clean_sessions if s.device_id})
    locations = sorted({s.location for s in clean_sessions if s.location})

    bl = BehaviouralBaseline.query.filter_by(
        scope_type="INDIVIDUAL", actor_code=actor_code
    ).first()
    if not bl:
        bl = BehaviouralBaseline(scope_type="INDIVIDUAL", actor_code=actor_code, role_code=role_code)
        db.session.add(bl)

    bl.role_code = role_code
    bl.sample_count = len(clean_sessions)
    bl.mean_session_duration = round(statistics.mean(durations), 2)
    bl.median_session_duration = round(med_dur, 2)
    bl.std_session_duration = round(statistics.stdev(durations) if len(durations) > 1 else 120.0, 2)
    bl.mad_session_duration = round(mad_dur, 2)
    bl.mean_api_freq = round(statistics.mean(api_freqs), 2)
    bl.std_api_freq = round(statistics.stdev(api_freqs) if len(api_freqs) > 1 else 3.0, 2)
    bl.mean_download_volume = round(statistics.mean(dl_vols), 2)
    bl.std_download_volume = round(statistics.stdev(dl_vols) if len(dl_vols) > 1 else 2.0, 2)
    bl.mean_export_freq = round(statistics.mean(exp_freqs), 2)
    bl.familiar_devices_json = safe_json_dumps(devices)
    bl.familiar_locations_json = safe_json_dumps(locations)
    bl.updated_at = utcnow()
    db.session.flush()
    return bl


def compare_metric_to_baseline(
    *,
    metric_name: str,
    current_value: float,
    expected_mean: float,
    expected_std: float,
    baseline_source: str,
    baseline_version: str,
) -> dict:
    """Compare a single numerical activity metric against its baseline."""
    std_safe = max(expected_std, 1.0)
    z_score = (current_value - expected_mean) / std_safe
    is_anomalous = z_score >= 2.5
    return {
        "metric": metric_name,
        "expected_value": f"{expected_mean:.1f} (±{std_safe:.1f})",
        "current_value": f"{current_value:.1f}",
        "deviation": f"{z_score:+.2f} std devs",
        "z_score": round(z_score, 2),
        "baseline_source": baseline_source,
        "baseline_version": baseline_version,
        "detection_result": "ANOMALOUS" if is_anomalous else "NORMAL",
    }
