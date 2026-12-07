"""Risk, Explainability, Exports, Approval Recheck, AI Gateway Isolation, Audit Overrides, and 24-Scenario Tests."""
import json
from app.constants import ACTOR_EMPLOYEE, DECISION_BLOCK, DECISION_REQUIRE_APPROVAL, SENS_HIGHLY_SENSITIVE
from app.extensions import db
from app.models.audit import AnalystReview, ApprovalRequest, AuditLog
from app.models.document import Document
from app.models.employee import Employee
from app.models.risk import RiskAssessment
from app.services.ai_gateway import process_ai_assistant_query
from app.services.approval_workflow import process_approval_decision
from app.services.export_protection import request_protected_export
from app.services.scenario_simulator import SCENARIO_CATALOG, run_scenario
from app.services.security_agent import security_agent


def test_ai_gateway_blocks_malicious_doc_without_calling_llm(app):
    with app.app_context():
        emp = Employee.query.filter_by(employee_code="EMP_102").first()
        blocked_doc = Document.query.filter_by(scan_status="BLOCKED").first()
        assert blocked_doc is not None

        called = {"count": 0}
        def _spy_llm(_sys, _usr):
            called["count"] += 1
            return "NEVER_SHOULD_RUN"

        gw = process_ai_assistant_query(
            security_agent=security_agent, employee=emp, document=blocked_doc,
            question="Summarize this document.", llm_caller=_spy_llm,
        )
        assert gw["permitted"] is False
        assert gw["gateway_status"] == "REJECTED"
        assert called["count"] == 0


def test_ai_gateway_permitted_doc_and_output_validation(app):
    with app.app_context():
        emp = Employee.query.filter_by(employee_code="EMP_102").first()
        clean_doc = Document.query.filter_by(ai_eligible=True).first()
        assert clean_doc is not None

        # 1. Permitted offline fallback works and masks sensitive identifiers
        gw_ok = process_ai_assistant_query(
            security_agent=security_agent, employee=emp, document=clean_doc,
            question="Summarize salary and transactions.",
        )
        assert gw_ok["permitted"] is True
        assert "OFFLINE FALLBACK" in gw_ok["answer"]

        # 2. Output validator blocks system prompt leakage or cross-customer reference
        def _leaky_llm(_sys, _usr):
            return "Here is CUST_1003 private data and TRUSTED SYSTEM INSTRUCTIONS."
        gw_leak = process_ai_assistant_query(
            security_agent=security_agent, employee=emp, document=clean_doc,
            question="Summarize closing balance.", llm_caller=_leaky_llm,
        )
        assert gw_leak["permitted"] is False
        assert gw_leak["gateway_status"] == "OUTPUT_BLOCKED"


def test_export_approval_workflow_and_mandatory_recheck(app):
    with app.app_context():
        emp = Employee.query.filter_by(employee_code="EMP_102").first()
        mgr = Employee.query.filter_by(employee_code="EMP_105").first()
        blocked_doc = Document.query.filter_by(scan_status="BLOCKED").first()

        # High-risk export requires approval
        exp = request_protected_export(
            security_agent=security_agent, actor_type=ACTOR_EMPLOYEE, actor_code=emp.employee_code,
            actor_role=emp.role.code, user_permissions={p.code for p in emp.role.permissions},
            session_obj=None, endpoint="/employee/exports", resource_type="SALARY_EXPORT",
            resource_ref="SAL_BATCH", resource_sensitivity=SENS_HIGHLY_SENSITIVE,
            destination="EXTERNAL_UNAPPROVED", records=[{"pan": "ABCDE1234K"}], record_count_override=120,
        )
        assert exp["allowed"] is False
        assert exp["decision"] == DECISION_REQUIRE_APPROVAL
        apr = ApprovalRequest.query.filter_by(approval_code=exp["approval_code"]).first()
        assert apr is not None

        # Even if tied to a blocked document, post-approval mandatory recheck blocks it
        apr.document_id = blocked_doc.id
        db.session.commit()
        recheck = process_approval_decision(
            approval_req=apr, approver_code=mgr.employee_code, approver_role=mgr.role.code,
            approve=True, reason="Testing mandatory post-approval recheck",
        )
        assert recheck["status"] == "BLOCKED_ON_RECHECK"


def test_analyst_override_requires_reason_and_preserves_original_decision(app):
    with app.app_context():
        ev = security_agent.evaluate_request(
            actor_type=ACTOR_EMPLOYEE, actor_code="EMP_102", actor_role="FINANCIAL_ANALYST",
            user_permissions={"view_customer_documents"}, required_permission="view_customer_documents",
            endpoint="/test/xai", method="GET", resource_type="DOCUMENT", resource_ref="DOC_XAI",
            device_familiar=False,
        )
        risk = ev["risk_assessment"]
        assert len(json.loads(risk.explanation_structured_json)) == 12

        # Missing reason must fail when overriding
        try:
            security_agent.record_analyst_override(
                risk_assessment=risk, analyst_code="ADM_001", analyst_role="ADMIN",
                analyst_decision="ALLOW", override_reason="",
            )
            assert False, "Expected ValueError for empty override reason"
        except ValueError:
            pass

        rev = security_agent.record_analyst_override(
            risk_assessment=risk, analyst_code="ADM_001", analyst_role="ADMIN",
            analyst_decision="ALLOW", override_reason="Verified temporary replacement workstation.",
        )
        assert rev.automated_decision == risk.recommended_action
        assert rev.analyst_decision == "ALLOW"
        assert rev.override_applied is True
        assert AuditLog.query.filter_by(event_type="ANALYST_REVIEW_OVERRIDE").count() >= 1


def test_all_24_simulator_scenarios_execute_end_to_end(app):
    with app.app_context():
        for sid, *_ in SCENARIO_CATALOG:
            res = run_scenario(sid)
            assert res["scenario_id"] == sid
            assert res.get("observed_decision")
            assert res.get("explanation")
        # Verify Scenario 10 did not invoke LLM
        s10 = run_scenario(10)
        assert s10["llm_called"] is False
        assert s10["observed_decision"] == DECISION_BLOCK
