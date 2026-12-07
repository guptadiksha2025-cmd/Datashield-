"""
Keystroke Dynamics and Behavioural Authentication Engine.
Processes timing-only telemetry (never typed characters/passwords/PINs/PANs)
from a consented harmless typing exercise.
Computes all 10 required features and provides supplementary risk evidence.
"""
import statistics
from app.constants import (
    KS_INSUFFICIENT,
    KS_MILD,
    KS_NORMAL,
    KS_SIGNIFICANT,
)
from app.extensions import db
from app.models.keystroke import KeystrokeBaseline, KeystrokeSample
from app.services.alert_service import create_unified_alert
from app.utils import generate_code, safe_json_dumps, utcnow


def extract_keystroke_features(events: list[dict]) -> dict:
    """
    Compute the 10 keystroke dynamics features from browser timing events.
    Each event dict contains ONLY timing numbers (no key character stored):
      { "down_ms": float, "up_ms": float, "is_backspace": bool }
    Features computed:
      1. Dwell Time (up_ms - down_ms)
      2. Flight Time (next.down_ms - prev.up_ms)
      3. Digraph Latency (next.down_ms - prev.down_ms)
      4. Trigraph Latency (ev[i+2].down_ms - ev[i].down_ms)
      5. Typing Speed (chars per minute)
      6. Inter-Key Interval (IKI: next.down_ms - prev.down_ms)
      7. Pause Duration (flight > 500 ms)
      8. Backspace Frequency (backspaces / total events)
      9. Typing Rhythm Consistency (1 - normalized CV of IKI, 0..1)
      10. Statistical Timing Variability (combined std dev of dwell + flight)
    """
    if not events or len(events) < 5:
        raise ValueError("At least 5 keystroke timing events are required.")

    sorted_ev = sorted(events, key=lambda e: float(e["down_ms"]))
    dwells = []
    flights = []
    ikis = []
    digraphs = []
    trigraphs = []
    pauses = []
    backspaces = 0

    for idx, ev in enumerate(sorted_ev):
        down = float(ev["down_ms"])
        up = float(ev.get("up_ms", down + 90.0))
        dwell = max(10.0, min(1500.0, up - down))
        dwells.append(dwell)
        if ev.get("is_backspace"):
            backspaces += 1

        if idx > 0:
            prev_down = float(sorted_ev[idx - 1]["down_ms"])
            prev_up = float(sorted_ev[idx - 1].get("up_ms", prev_down + 90.0))
            iki = max(15.0, min(5000.0, down - prev_down))
            flight = max(-200.0, min(5000.0, down - prev_up))
            ikis.append(iki)
            digraphs.append(iki)
            flights.append(flight)
            if flight > 500.0:
                pauses.append(flight)

        if idx >= 2:
            tri = max(30.0, min(10000.0, down - float(sorted_ev[idx - 2]["down_ms"])))
            trigraphs.append(tri)

    total_span_ms = max(1000.0, float(sorted_ev[-1]["down_ms"]) - float(sorted_ev[0]["down_ms"]))
    cpm = (len(sorted_ev) / total_span_ms) * 60000.0

    mean_dwell = statistics.mean(dwells)
    med_dwell = statistics.median(dwells)
    std_dwell = statistics.stdev(dwells) if len(dwells) > 1 else 0.0

    mean_flight = statistics.mean(flights) if flights else 0.0
    std_flight = statistics.stdev(flights) if len(flights) > 1 else 0.0

    mean_iki = statistics.mean(ikis) if ikis else 0.0
    std_iki = statistics.stdev(ikis) if len(ikis) > 1 else 0.0
    mean_digraph = statistics.mean(digraphs) if digraphs else 0.0
    mean_trigraph = statistics.mean(trigraphs) if trigraphs else 0.0
    avg_pause = statistics.mean(pauses) if pauses else 0.0
    backspace_freq = backspaces / len(sorted_ev)

    cv_iki = (std_iki / mean_iki) if mean_iki > 0 else 1.0
    rhythm_consistency = max(0.0, min(1.0, 1.0 - min(1.0, cv_iki)))
    timing_variability = round(std_dwell + std_flight, 2)

    return {
        "char_count": len(sorted_ev),
        "mean_dwell_ms": round(mean_dwell, 2),
        "median_dwell_ms": round(med_dwell, 2),
        "std_dwell_ms": round(std_dwell, 2),
        "mean_flight_ms": round(mean_flight, 2),
        "std_flight_ms": round(std_flight, 2),
        "mean_iki_ms": round(mean_iki, 2),
        "mean_digraph_ms": round(mean_digraph, 2),
        "mean_trigraph_ms": round(mean_trigraph, 2),
        "typing_speed_cpm": round(cpm, 2),
        "avg_pause_ms": round(avg_pause, 2),
        "backspace_freq": round(backspace_freq, 4),
        "rhythm_consistency": round(rhythm_consistency, 3),
        "timing_variability": timing_variability,
    }


def evaluate_and_record_keystroke_sample(
    *,
    actor_type: str,
    actor_code: str,
    session_id: int | None,
    consent_given: bool,
    features: dict,
    prompt_label: str = "Standard Banking Verification Phrase",
    enroll_if_normal: bool = True,
    is_synthetic: bool = False,
) -> tuple[KeystrokeSample, dict]:
    """
    Compare extracted timing features against the user's KeystrokeBaseline.
    Requires >= 3 enrolled samples; otherwise returns INSUFFICIENT DATA with clear message.
    """
    if not consent_given:
        raise PermissionError("Explicit user consent is required before processing keystroke timing.")

    baseline = KeystrokeBaseline.query.filter_by(actor_code=actor_code).first()
    reasons = []

    if not baseline or baseline.sample_count < 3:
        classification = KS_INSUFFICIENT
        status_note = "Keystroke baseline unavailable – insufficient samples."
        reasons.append(status_note)
        if enroll_if_normal:
            baseline = _update_keystroke_baseline(actor_type, actor_code, features, baseline)
    else:
        dwell_diff = abs(features["mean_dwell_ms"] - baseline.avg_dwell_ms)
        dwell_z = dwell_diff / max(baseline.std_dwell_ms, 12.0)

        flight_diff = abs(features["mean_flight_ms"] - baseline.avg_flight_ms)
        flight_z = flight_diff / max(baseline.std_flight_ms, 25.0)

        speed_ratio = features["typing_speed_cpm"] / max(baseline.typing_speed_cpm, 1.0)
        rhythm_diff = abs(features["rhythm_consistency"] - baseline.rhythm_consistency)

        if speed_ratio > 1.55:
            reasons.append(f"Unusually fast typing ({features['typing_speed_cpm']:.0f} cpm vs baseline {baseline.typing_speed_cpm:.0f} cpm).")
        elif speed_ratio < 0.55:
            reasons.append(f"Unusually slow typing ({features['typing_speed_cpm']:.0f} cpm vs baseline {baseline.typing_speed_cpm:.0f} cpm).")

        if dwell_z >= 2.5:
            reasons.append(f"Dwell-time deviation ({features['mean_dwell_ms']:.1f} ms vs baseline {baseline.avg_dwell_ms:.1f} ms).")
        if flight_z >= 2.5:
            reasons.append(f"Flight-time deviation ({features['mean_flight_ms']:.1f} ms vs baseline {baseline.avg_flight_ms:.1f} ms).")
        if features["avg_pause_ms"] > max(900.0, baseline.avg_pause_ms * 2.2):
            reasons.append(f"Unusual pause duration ({features['avg_pause_ms']:.0f} ms).")
        if rhythm_diff >= 0.28:
            reasons.append(f"Abnormal typing rhythm consistency ({features['rhythm_consistency']:.2f} vs {baseline.rhythm_consistency:.2f}).")
        if features["timing_variability"] > max(260.0, baseline.timing_variability * 2.0):
            reasons.append("Significant statistical timing variability.")

        if len(reasons) >= 2 or dwell_z >= 3.8 or flight_z >= 3.8:
            classification = KS_SIGNIFICANT
            status_note = "Significant keystroke timing deviation (supplementary evidence only)."
        elif len(reasons) == 1:
            classification = KS_MILD
            status_note = "Mild keystroke timing deviation (supplementary evidence; may reflect keyboard or fatigue)."
        else:
            classification = KS_NORMAL
            status_note = "Keystroke timing consistent with enrolled profile."
            if enroll_if_normal:
                baseline = _update_keystroke_baseline(actor_type, actor_code, features, baseline)

    sample = KeystrokeSample(
        sample_code=generate_code("KS", 8),
        actor_type=actor_type,
        actor_code=actor_code,
        session_id=session_id,
        consent_given=consent_given,
        prompt_label=prompt_label[:80],
        char_count=features["char_count"],
        mean_dwell_ms=features["mean_dwell_ms"],
        median_dwell_ms=features["median_dwell_ms"],
        std_dwell_ms=features["std_dwell_ms"],
        mean_flight_ms=features["mean_flight_ms"],
        std_flight_ms=features["std_flight_ms"],
        mean_iki_ms=features["mean_iki_ms"],
        mean_digraph_ms=features["mean_digraph_ms"],
        mean_trigraph_ms=features["mean_trigraph_ms"],
        typing_speed_cpm=features["typing_speed_cpm"],
        avg_pause_ms=features["avg_pause_ms"],
        backspace_freq=features["backspace_freq"],
        rhythm_consistency=features["rhythm_consistency"],
        timing_variability=features["timing_variability"],
        classification=classification,
        anomaly_reasons_json=safe_json_dumps(reasons),
        is_synthetic=is_synthetic,
        timestamp=utcnow(),
    )
    db.session.add(sample)
    db.session.flush()

    if classification == KS_SIGNIFICANT and not is_synthetic:
        create_unified_alert(
            category="User Behaviour",
            alert_type="KEYSTROKE_DEVIATION",
            severity="MEDIUM",
            actor_type=actor_type,
            actor_code=actor_code,
            affected_user=actor_code,
            session_id=session_id,
            source="Keystroke Verification",
            action_taken="FLAGGED",
            title=f"Unusual Typing Rhythm for {actor_code}",
            description=f"Keystroke timing deviated from normal pattern for {actor_code}.",
            dedupe_key=f"KS:{actor_code}",
        )

    return sample, {
        "classification": classification,
        "status_note": status_note,
        "reasons": reasons,
        "sample_count": baseline.sample_count if baseline else 0,
        "baseline_version": baseline.baseline_version if baseline else "unavailable",
    }


def _update_keystroke_baseline(
    actor_type: str,
    actor_code: str,
    features: dict,
    existing: KeystrokeBaseline | None,
) -> KeystrokeBaseline:
    if not existing:
        bl = KeystrokeBaseline(
            actor_type=actor_type,
            actor_code=actor_code,
            consent_given=True,
            sample_count=1,
            avg_dwell_ms=features["mean_dwell_ms"],
            median_dwell_ms=features["median_dwell_ms"],
            std_dwell_ms=max(15.0, features["std_dwell_ms"]),
            avg_flight_ms=features["mean_flight_ms"],
            std_flight_ms=max(30.0, features["std_flight_ms"]),
            avg_iki_ms=features["mean_iki_ms"],
            avg_digraph_ms=features["mean_digraph_ms"],
            avg_trigraph_ms=features["mean_trigraph_ms"],
            typing_speed_cpm=features["typing_speed_cpm"],
            avg_pause_ms=features["avg_pause_ms"],
            backspace_rate=features["backspace_freq"],
            rhythm_consistency=features["rhythm_consistency"],
            timing_variability=features["timing_variability"],
            baseline_version="ks-v1.0",
            updated_at=utcnow(),
        )
        db.session.add(bl)
        db.session.flush()
        return bl

    n = existing.sample_count
    new_n = n + 1

    def _avg(old_v, new_v):
        return round((old_v * n + new_v) / new_n, 3)

    existing.sample_count = new_n
    existing.avg_dwell_ms = _avg(existing.avg_dwell_ms, features["mean_dwell_ms"])
    existing.median_dwell_ms = _avg(existing.median_dwell_ms, features["median_dwell_ms"])
    existing.std_dwell_ms = _avg(existing.std_dwell_ms, max(15.0, features["std_dwell_ms"]))
    existing.avg_flight_ms = _avg(existing.avg_flight_ms, features["mean_flight_ms"])
    existing.std_flight_ms = _avg(existing.std_flight_ms, max(30.0, features["std_flight_ms"]))
    existing.avg_iki_ms = _avg(existing.avg_iki_ms, features["mean_iki_ms"])
    existing.avg_digraph_ms = _avg(existing.avg_digraph_ms, features["mean_digraph_ms"])
    existing.avg_trigraph_ms = _avg(existing.avg_trigraph_ms, features["mean_trigraph_ms"])
    existing.typing_speed_cpm = _avg(existing.typing_speed_cpm, features["typing_speed_cpm"])
    existing.avg_pause_ms = _avg(existing.avg_pause_ms, features["avg_pause_ms"])
    existing.backspace_rate = _avg(existing.backspace_rate, features["backspace_freq"])
    existing.rhythm_consistency = _avg(existing.rhythm_consistency, features["rhythm_consistency"])
    existing.timing_variability = _avg(existing.timing_variability, features["timing_variability"])
    existing.updated_at = utcnow()
    db.session.flush()
    return existing


def get_latest_active_keystroke_status(actor_code: str) -> dict:
    """Return latest non-excluded keystroke classification for an actor."""
    sample = (
        KeystrokeSample.query.filter_by(actor_code=actor_code, excluded_by_analyst=False)
        .order_by(KeystrokeSample.timestamp.desc())
        .first()
    )
    bl = KeystrokeBaseline.query.filter_by(actor_code=actor_code).first()
    if not sample:
        if not bl or bl.sample_count < 3:
            return {"classification": KS_INSUFFICIENT, "note": "Keystroke baseline unavailable – insufficient samples."}
        return {"classification": KS_NORMAL, "note": "Baseline available; no recent typing sample in session."}
    return {
        "classification": sample.classification,
        "sample_code": sample.sample_code,
        "note": f"Latest keystroke sample ({sample.sample_code}): {sample.classification} (supplementary evidence).",
    }
