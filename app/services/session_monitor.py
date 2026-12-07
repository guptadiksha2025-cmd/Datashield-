"""
Session Monitoring Service: creates, updates, terminates, and evaluates active sessions
for excessive activity, bulk downloads, unusual durations, and concurrent sessions.
"""
from app.extensions import db
from app.models.session import Session
from app.services.baseline_engine import compare_metric_to_baseline, get_effective_baseline
from app.utils import generate_code, utcnow


def create_user_session(
    *,
    actor_type: str,
    actor_code: str,
    actor_role: str,
    device_id: str,
    location: str,
    initial_anomaly_score: float = 0.0,
    is_synthetic: bool = False,
) -> Session:
    sess = Session(
        session_code=generate_code("SES", 10),
        actor_type=actor_type,
        actor_code=actor_code,
        actor_role=actor_role,
        device_id=device_id[:80],
        location=location[:80],
        started_at=utcnow(),
        last_activity_at=utcnow(),
        is_active=True,
        anomaly_score=initial_anomaly_score,
        is_synthetic=is_synthetic,
    )
    db.session.add(sess)
    db.session.flush()
    return sess


def record_session_activity(sess: Session, action_type: str, record_count: int = 1) -> dict:
    """Increment session counters and check session-level anomalies against baseline."""
    if not sess:
        return {"anomalies": [], "comparisons": [], "uba_score": 0.0}

    now = utcnow()
    sess.last_activity_at = now
    sess.duration_seconds = max(1, int((now - sess.started_at).total_seconds()))
    sess.action_count += 1

    act = action_type.upper()
    if act == "API_QUERY":
        sess.api_query_count += 1
    elif act == "SEARCH":
        sess.search_count += 1
    elif act == "DOWNLOAD":
        sess.download_count += record_count
    elif act == "COPY":
        sess.copy_count += 1
    elif act == "EXPORT":
        sess.export_count += 1

    baseline, bl_source = get_effective_baseline(sess.actor_code, sess.actor_role)
    bl_version = baseline.baseline_version if baseline else "v1.0-proto"

    comparisons = []
    anomalies = []
    score = 0.0

    if baseline:
        api_cmp = compare_metric_to_baseline(
            metric_name="Session API Queries",
            current_value=float(sess.api_query_count),
            expected_mean=baseline.mean_api_freq,
            expected_std=baseline.std_api_freq,
            baseline_source=bl_source,
            baseline_version=bl_version,
        )
        comparisons.append(api_cmp)
        if api_cmp["detection_result"] == "ANOMALOUS":
            anomalies.append("EXCESSIVE_API_REQUESTS")
            score += 20.0

        dl_cmp = compare_metric_to_baseline(
            metric_name="Session Download Volume",
            current_value=float(sess.download_count),
            expected_mean=baseline.mean_download_volume,
            expected_std=baseline.std_download_volume,
            baseline_source=bl_source,
            baseline_version=bl_version,
        )
        comparisons.append(dl_cmp)
        if dl_cmp["detection_result"] == "ANOMALOUS":
            anomalies.append("BULK_DOWNLOAD_ANOMALY")
            score += 25.0

    # Concurrent active sessions check
    active_sessions = Session.query.filter_by(actor_code=sess.actor_code, is_active=True).count()
    if active_sessions >= 3:
        anomalies.append("CONCURRENT_SESSIONS")
        score += 15.0

    sess.anomaly_score = max(sess.anomaly_score, min(100.0, score))
    db.session.flush()
    return {
        "anomalies": anomalies,
        "comparisons": comparisons,
        "uba_score": sess.anomaly_score,
        "baseline_source": bl_source,
        "baseline_version": bl_version,
    }


def end_user_session(sess: Session | None, reason: str = "User logout") -> None:
    if not sess:
        return
    now = utcnow()
    sess.ended_at = now
    sess.duration_seconds = max(1, int((now - sess.started_at).total_seconds()))
    sess.is_active = False
    sess.terminated_reason = reason[:120]
    db.session.flush()
