"""User Behaviour Analytics, Baselines, Sequence Correlation, and Keystroke Dynamics Tests."""
from app.constants import ACTOR_EMPLOYEE, KS_INSUFFICIENT, KS_NORMAL, KS_SIGNIFICANT
from app.extensions import db
from app.services.baseline_engine import get_effective_baseline
from app.services.behaviour_monitor import analyze_and_record_login
from app.services.keystroke_analysis import evaluate_and_record_keystroke_sample, extract_keystroke_features
from app.services.sequence_detection import detect_correlated_sequence
from app.services.session_monitor import create_user_session, record_session_activity


def test_role_level_baseline_fallback_for_new_actor(app):
    with app.app_context():
        bl, src = get_effective_baseline("EMP_NEW_999", "FINANCIAL_ANALYST")
        assert bl is not None
        assert "Role-level baseline used" in src


def test_login_and_correlated_sequence_detection(app):
    with app.app_context():
        for _ in range(3):
            analyze_and_record_login(
                actor_type=ACTOR_EMPLOYEE, actor_code="EMP_102", actor_role="FINANCIAL_ANALYST",
                success=False, device_id="DEV_UNKNOWN_X", location="Remote-X", force_working_hours=False,
            )
        lg_ok = analyze_and_record_login(
            actor_type=ACTOR_EMPLOYEE, actor_code="EMP_102", actor_role="FINANCIAL_ANALYST",
            success=True, device_id="DEV_UNKNOWN_X", location="Remote-X", force_working_hours=False,
        )
        assert "NEW_DEVICE" in lg_ok["anomalies"]
        assert "SUCCESS_AFTER_MULTIPLE_FAILURES" in lg_ok["anomalies"]

        sess = create_user_session(
            actor_type=ACTOR_EMPLOYEE, actor_code="EMP_102", actor_role="FINANCIAL_ANALYST",
            device_id="DEV_UNKNOWN_X", location="Remote-X",
        )
        sess.search_count = 5
        sess.api_query_count = 10
        record_session_activity(sess, "EXPORT", record_count=120)
        seq = detect_correlated_sequence(
            actor_code="EMP_102", actor_type=ACTOR_EMPLOYEE, session=sess,
            current_action="EXPORT", current_record_count=120,
        )
        assert seq["is_correlated_threat"] is True
        assert seq["sequence_risk_bonus"] >= 16.0
        assert "Bulk Export" in seq["sequence_pattern"]


def test_keystroke_features_enrollment_and_anomaly_detection(app):
    with app.app_context():
        # Insufficient samples for EMP_101 initially
        events_normal = [{"down_ms": 100.0 + i * 185.0, "up_ms": 195.0 + i * 185.0, "is_backspace": False} for i in range(25)]
        feats = extract_keystroke_features(events_normal)
        assert feats["mean_dwell_ms"] > 0
        assert feats["mean_digraph_ms"] > 0
        assert feats["mean_trigraph_ms"] > 0
        assert 0.0 <= feats["rhythm_consistency"] <= 1.0

        _, info1 = evaluate_and_record_keystroke_sample(
            actor_type=ACTOR_EMPLOYEE, actor_code="EMP_101", session_id=None,
            consent_given=True, features=feats, enroll_if_normal=True,
        )
        assert info1["classification"] == KS_INSUFFICIENT

        # EMP_102 already has 3 enrolled baseline samples -> normal matches, erratic deviates
        _, info_norm = evaluate_and_record_keystroke_sample(
            actor_type=ACTOR_EMPLOYEE, actor_code="EMP_102", session_id=None,
            consent_given=True, features=feats, enroll_if_normal=False,
        )
        assert info_norm["classification"] == KS_NORMAL

        events_erratic = [{"down_ms": 100.0 + i * 520.0 + (900.0 if i % 4 == 0 else 0.0), "up_ms": 380.0 + i * 520.0 + (900.0 if i % 4 == 0 else 0.0), "is_backspace": (i % 3 == 0)} for i in range(25)]
        feats_err = extract_keystroke_features(events_erratic)
        _, info_dev = evaluate_and_record_keystroke_sample(
            actor_type=ACTOR_EMPLOYEE, actor_code="EMP_102", session_id=None,
            consent_given=True, features=feats_err, enroll_if_normal=False,
        )
        assert info_dev["classification"] == KS_SIGNIFICANT
        db.session.commit()
