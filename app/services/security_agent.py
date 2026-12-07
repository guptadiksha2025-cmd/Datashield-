"""
Central DataShield Adaptive Security Agent.
Coordinates:
  - Application Firewall & 12-Policy Engine
  - Content Inspection
  - UBA Login, Session & Access Monitoring
  - Sequence Correlation Engine
  - Keystroke Dynamics
  - Adaptive Risk Engine
  - Explainable AI Engine
  - Security Alerts & Audit Logging
"""
from app.constants import (
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_REQUIRE_APPROVAL,
    DECISION_RESTRICT,
    SENS_CONFIDENTIAL,
)
from app.extensions import db
from app.models.audit import AnalystReview
from app.models.risk import RiskAssessment
from app.models.security import SecurityAlert
from app.models.session import LoginEvent
from app.services.access_monitor import record_data_access
from app.services.alert_service import create_unified_alert
from app.services.application_firewall import check_and_record_api_request, evaluate_firewall_request
from app.services.audit_logger import record_audit, record_security_log
from app.services.baseline_engine import get_effective_baseline
from app.services.behaviour_monitor import is_within_working_hours
from app.services.keystroke_analysis import get_latest_active_keystroke_status
from app.services.notification_service import notify_admins
from app.services.risk_engine import calculate_adaptive_risk
from app.services.sequence_detection import detect_correlated_sequence
from app.services.session_monitor import record_session_activity
from app.utils import generate_code, utcnow


class DataShieldAdaptiveSecurityAgent:
    """Central security orchestration agent enforcing deterministic backend decisions."""

    def evaluate_request(
        self,
        *,
        actor_type: str,
        actor_code: str,
        actor_role: str,
        user_permissions: set[str],
        required_permission: str | None = None,
        endpoint_allowed_roles: set[str] | None = None,
        session_obj=None,
        endpoint: str,
        method: str = "GET",
        device_id: str = "web-browser",
        ip_or_source: str = "127.0.0.1",
        resource_id: int | None = None,
        resource_type: str = "FINANCIAL_RECORD",
        resource_ref: str = "",
        resource_sensitivity: str = SENS_CONFIDENTIAL,
        operation: str = "VIEW",
        destination: str = "INTERNAL_PORTAL",
        record_count: int = 1,
        authenticated: bool = True,
        cross_customer_violation: bool = False,
        device_familiar: bool | None = None,
        location_familiar: bool | None = None,
        is_working_hours: bool | None = None,
        recent_failed_logins_override: int | None = None,
        rate_limit_override: int | None = None,
        prompt_injection_info: dict | None = None,
        content_inspection_info: dict | None = None,
        document_id: int | None = None,
        document_scan_status: str = "",
        honey_token_triggered: bool = False,
        keystroke_override: dict | None = None,
        is_synthetic: bool = False,
        commit: bool = True,
    ) -> dict:
        """
        Full central security workflow:
        API Request -> Rate Limit -> Session Activity -> UBA Baseline & Sequence ->
        Keystroke Evidence -> 12-Policy Firewall -> Adaptive Risk + XAI ->
        Alerts -> Audit Log -> Enforcement Decision.
        """
        # 1. Record API request and evaluate rate limit
        api_req, rate_exceeded = check_and_record_api_request(
            actor_type=actor_type,
            actor_code=actor_code,
            session_id=session_obj.id if session_obj else None,
            endpoint=endpoint,
            method=method,
            device_id=device_id,
            ip_or_source=ip_or_source,
            rate_limit_override=rate_limit_override,
        )

        # 2. Update session metrics and get UBA session signals
        session_info = record_session_activity(session_obj, operation, record_count)

        # 3. Determine login / context familiarity
        last_login = (
            LoginEvent.query.filter_by(actor_code=actor_code)
            .order_by(LoginEvent.timestamp.desc())
            .first()
        )
        if device_familiar is None:
            device_familiar = last_login.device_familiar if last_login else True
        if location_familiar is None:
            location_familiar = last_login.location_familiar if last_login else True
        if is_working_hours is None:
            is_working_hours = is_within_working_hours()
        recent_fails = (
            recent_failed_logins_override
            if recent_failed_logins_override is not None
            else (last_login.failed_count_recent if last_login else 0)
        )

        # 4. Baseline and role-volume check
        baseline, bl_source = get_effective_baseline(actor_code, actor_role)
        bl_version = baseline.baseline_version if baseline else "v1.0-proto"
        role_high_vol_ok = bool(
            actor_role in {"FINANCIAL_ANALYST", "SENIOR_ANALYST", "SECURITY_ANALYST", "MANAGER"}
            and baseline
            and record_count <= max(150.0, baseline.mean_download_volume * 2.0)
        )

        # 5. Correlated sequence detection
        seq_info = detect_correlated_sequence(
            actor_code=actor_code,
            actor_type=actor_type,
            session=session_obj,
            current_action=operation,
            current_record_count=record_count,
            is_synthetic=is_synthetic,
        )

        # 6. Keystroke dynamics supplementary evidence
        ks_status = keystroke_override or get_latest_active_keystroke_status(actor_code)

        # 7. Permission validation
        perm_granted = True
        if not authenticated:
            perm_granted = False
        elif cross_customer_violation:
            perm_granted = False
        elif endpoint_allowed_roles and actor_role not in endpoint_allowed_roles:
            perm_granted = False
        elif required_permission and required_permission not in user_permissions:
            perm_granted = False

        # 8. Build Policy Engine context
        pi_info = prompt_injection_info or {}
        cont_info = content_inspection_info or {}
        pi_active = int(pi_info.get("active_threat_count") or 0) > 0
        pi_cls = pi_info.get("classification", "BENIGN / INFORMATIONAL")
        pi_sev = "CRITICAL" if pi_cls == "CRITICAL" else ("HIGH" if pi_active else "LOW")

        uba_score = max(
            float(session_info.get("uba_score") or 0.0),
            float(seq_info.get("sequence_risk_bonus") or 0.0) * 2.2,
            25.0 if recent_fails >= 3 else 0.0,
        )

        # Pre-estimate risk for Policy 12 check
        est_risk = (
            (25.0 if not device_familiar else 0.0)
            + (15.0 if not is_working_hours else 0.0)
            + (25.0 if destination not in {"INTERNAL_PORTAL", "COMPLIANCE_ARCHIVE", "REGISTERED_AUDIT_VAULT", "CUSTOMER_DOWNLOAD_PORTAL"} else 0.0)
            + (20.0 if record_count > 50 and not role_high_vol_ok else 0.0)
            + (float(seq_info.get("sequence_risk_bonus") or 0.0))
        )

        policy_ctx = {
            "authenticated": authenticated,
            "actor_role": actor_role,
            "endpoint_allowed_roles": endpoint_allowed_roles,
            "user_permissions": user_permissions,
            "required_permission": required_permission,
            "cross_customer_violation": cross_customer_violation,
            "resource_sensitivity": resource_sensitivity,
            "operation": operation,
            "destination": destination,
            "record_count": record_count,
            "is_working_hours": is_working_hours,
            "device_familiar": device_familiar,
            "location_familiar": location_familiar,
            "rate_limit_exceeded": rate_exceeded,
            "contains_sensitive_content": bool(cont_info.get("contains_sensitive_data")),
            "uba_anomaly_score": uba_score,
            "honey_token_triggered": honey_token_triggered,
            "prompt_injection_detected": pi_active,
            "prompt_injection_severity": pi_sev,
            "document_scan_status": document_scan_status,
            "risk_score_estimate": est_risk,
            "role_baseline_high_volume_ok": role_high_vol_ok,
        }

        # 9. Evaluate Firewall Policies
        fw_event, pol_res = evaluate_firewall_request(
            api_request=api_req,
            actor_type=actor_type,
            actor_code=actor_code,
            actor_role=actor_role,
            session_id=session_obj.id if session_obj else None,
            endpoint=endpoint,
            method=method,
            resource_id=resource_id,
            resource_type=resource_type,
            resource_sensitivity=resource_sensitivity,
            operation=operation,
            destination=destination,
            record_count=record_count,
            policy_context=policy_ctx,
            risk_score=est_risk,
            is_synthetic=is_synthetic,
        )

        # 10. Calculate Adaptive Risk & XAI Explanation
        assessment = calculate_adaptive_risk(
            actor_type=actor_type,
            actor_code=actor_code,
            actor_role=actor_role,
            session_id=session_obj.id if session_obj else None,
            session_code=session_obj.session_code if session_obj else "",
            resource_id=resource_id,
            resource_ref=resource_ref or resource_type,
            resource_sensitivity=resource_sensitivity,
            operation=operation,
            destination=destination,
            record_count=record_count,
            authenticated=authenticated,
            permission_granted=perm_granted,
            cross_customer_violation=cross_customer_violation,
            device_familiar=device_familiar,
            location_familiar=location_familiar,
            is_working_hours=is_working_hours,
            recent_failed_logins=recent_fails,
            rate_limit_exceeded=rate_exceeded,
            uba_anomalies=session_info.get("anomalies", []),
            sequence_info=seq_info,
            keystroke_status=ks_status,
            prompt_injection_info=pi_info,
            content_inspection_info=cont_info,
            document_scan_status=document_scan_status,
            document_id=document_id,
            firewall_event_id=fw_event.id,
            policy_eval_result=pol_res,
            honey_token_triggered=honey_token_triggered,
            role_baseline_high_volume_ok=role_high_vol_ok,
            baseline_source=bl_source,
            baseline_version=bl_version,
            is_synthetic=is_synthetic,
        )

        final_decision = assessment.recommended_action
        fw_event.risk_score = assessment.risk_score
        fw_event.decision = final_decision

        # 11. Record Data Access Event
        record_data_access(
            actor_type=actor_type,
            actor_code=actor_code,
            actor_role=actor_role,
            session_id=session_obj.id if session_obj else None,
            resource_id=resource_id,
            resource_type=resource_type,
            resource_ref=resource_ref or resource_type,
            resource_sensitivity=resource_sensitivity,
            action=operation,
            record_count=record_count,
            destination=destination,
            permission_granted=perm_granted and final_decision != DECISION_BLOCK,
            is_synthetic=is_synthetic,
        )

        # 12. Generate Unified Security Alerts for elevated/blocked decisions
        if final_decision in {DECISION_BLOCK, DECISION_RESTRICT, DECISION_REQUIRE_APPROVAL} or assessment.risk_score >= 65.0:
            if honey_token_triggered:
                alert_cat, alert_type = "Honey Token", "HONEY_TOKEN_ACCESS"
            elif pi_active:
                alert_cat, alert_type = "Prompt Injection", "PROMPT_INJECTION"
            elif rate_exceeded:
                alert_cat, alert_type = "Firewall", "RATE_LIMIT_VIOLATION"
            elif not perm_granted or cross_customer_violation:
                alert_cat, alert_type = "Firewall", "UNAUTHORIZED_ACCESS"
            elif seq_info.get("is_correlated_threat") or not device_familiar or not location_familiar:
                alert_cat, alert_type = "User Behaviour", "UBA_ANOMALY"
            elif operation in {"EXPORT", "DOWNLOAD"}:
                alert_cat, alert_type = "Firewall", "HIGH_RISK_EXPORT"
            else:
                alert_cat, alert_type = "Firewall", "CRITICAL_RISK_EVENT"

            sev = "CRITICAL" if (final_decision == DECISION_BLOCK or assessment.risk_score >= 85.0) else "HIGH"
            create_unified_alert(
                category=alert_cat,
                alert_type=alert_type,
                severity=sev,
                actor_type=actor_type,
                actor_code=actor_code,
                affected_user=actor_code,
                session_id=session_obj.id if session_obj else None,
                session_code=session_obj.session_code if session_obj else "",
                document_id=document_id,
                risk_assessment_id=assessment.id,
                source=endpoint,
                action_taken=final_decision,
                title=f"{final_decision}: {operation} on {resource_ref or resource_type}",
                description=assessment.explanation_text,
                dedupe_key=f"{alert_cat}:{alert_type}:{actor_code}:{resource_ref or endpoint}",
                is_synthetic=is_synthetic,
                notify_admin=(sev == "CRITICAL"),
            )

        # 13. Audit Trail
        record_audit(
            event_type=f"FIREWALL_{operation}",
            actor_type=actor_type,
            actor_code=actor_code,
            actor_role=actor_role,
            session_code=session_obj.session_code if session_obj else "",
            resource_ref=resource_ref or resource_type,
            document_id=document_id,
            action_details=f"{method} {endpoint} | {operation} ({record_count} rec) -> {destination}",
            matched_policy=assessment.matched_policy_summary,
            risk_score=assessment.risk_score,
            risk_level=assessment.risk_level,
            security_decision=final_decision,
            evidence_summary=assessment.explanation_text[:600],
            processing_status="ENFORCED",
            is_synthetic=is_synthetic,
            commit=False,
        )

        record_security_log({
            "event_code": fw_event.event_code,
            "assessment_code": assessment.assessment_code,
            "actor_code": actor_code,
            "operation": operation,
            "decision": final_decision,
            "risk_score": assessment.risk_score,
            "matched_policies": pol_res["matched_policy_codes"],
        })

        if commit:
            db.session.commit()

        return {
            "decision": final_decision,
            "allowed": final_decision in {DECISION_ALLOW, "WARN"},
            "firewall_event": fw_event,
            "risk_assessment": assessment,
            "policy_evaluation": pol_res,
            "sequence_info": seq_info,
            "keystroke_status": ks_status,
        }

    def record_analyst_override(
        self,
        *,
        risk_assessment: RiskAssessment,
        analyst_code: str,
        analyst_role: str,
        analyst_decision: str,
        override_reason: str,
        notes: str = "",
        alert_id: int | None = None,
    ) -> AnalystReview:
        """
        Record an analyst review/override while preserving the original automated decision.
        Mandatory override reason required whenever analyst_decision differs from automated decision.
        """
        if analyst_role not in {"ADMIN", "SECURITY_ANALYST", "MANAGER"}:
            raise PermissionError("Insufficient permissions to record analyst review.")
        override = analyst_decision != risk_assessment.recommended_action
        if override and not (override_reason or "").strip():
            raise ValueError("Mandatory override reason is required when overriding an automated decision.")

        rev = AnalystReview(
            risk_assessment_id=risk_assessment.id,
            alert_id=alert_id,
            analyst_code=analyst_code,
            automated_decision=risk_assessment.recommended_action,
            analyst_decision=analyst_decision,
            override_applied=override,
            override_reason=(override_reason or "").strip(),
            notes=(notes or "").strip(),
            reviewed_at=utcnow(),
        )
        db.session.add(rev)

        if alert_id:
            alt = db.session.get(SecurityAlert, alert_id)
            if alt:
                alt.status = "RESOLVED"

        record_audit(
            event_type="ANALYST_REVIEW_OVERRIDE" if override else "ANALYST_REVIEW_CONFIRMED",
            actor_type="ADMIN" if analyst_role == "ADMIN" else "EMPLOYEE",
            actor_code=analyst_code,
            actor_role=analyst_role,
            resource_ref=risk_assessment.assessment_code,
            document_id=risk_assessment.document_id,
            action_details=(
                f"Analyst {analyst_code} reviewed {risk_assessment.assessment_code}: "
                f"automated={risk_assessment.recommended_action} -> analyst={analyst_decision}"
            ),
            risk_score=risk_assessment.risk_score,
            risk_level=risk_assessment.risk_level,
            security_decision=analyst_decision,
            evidence_summary=override_reason or notes,
            commit=False,
        )
        db.session.commit()
        return rev


security_agent = DataShieldAdaptiveSecurityAgent()
