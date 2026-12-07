"""Application Firewall, 12 Policies, Priority Precedence, Rate Limit, and Off-Hours Tests."""
from app.constants import (
    ACTOR_EMPLOYEE,
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_REQUIRE_APPROVAL,
    DECISION_RESTRICT,
    DECISION_WARN,
    SENS_HIGHLY_SENSITIVE,
)
from app.models.policy import FirewallPolicy
from app.services.policy_engine import evaluate_policies
from app.services.security_agent import security_agent


def test_all_12_policies_present_and_evaluated(app):
    with app.app_context():
        pols = FirewallPolicy.query.order_by(FirewallPolicy.policy_number.asc()).all()
        assert len(pols) == 12
        assert [p.policy_number for p in pols] == list(range(1, 13))


def test_mandatory_policy_precedence_cannot_be_overridden(app):
    with app.app_context():
        # Policy 1 (mandatory BLOCK) + Policy 11 (mandatory BLOCK)
        res = evaluate_policies({
            "authenticated": False,
            "actor_role": "ANONYMOUS",
            "user_permissions": set(),
            "operation": "VIEW",
            "resource_sensitivity": SENS_HIGHLY_SENSITIVE,
            "destination": "INTERNAL_PORTAL",
            "record_count": 1,
        })
        assert res["final_decision"] == DECISION_BLOCK
        assert "POL_01" in res["matched_policy_codes"]


def test_policy_checks_for_destination_bulk_offhours_ratelimit(app):
    with app.app_context():
        # Unapproved destination + bulk + off-hours -> REQUIRE_APPROVAL
        res = evaluate_policies({
            "authenticated": True,
            "actor_role": "FINANCIAL_ANALYST",
            "user_permissions": {"export_financial_data"},
            "required_permission": "export_financial_data",
            "operation": "EXPORT",
            "resource_sensitivity": SENS_HIGHLY_SENSITIVE,
            "destination": "EXTERNAL_UNKNOWN",
            "record_count": 200,
            "is_working_hours": False,
            "device_familiar": False,
            "location_familiar": False,
            "contains_sensitive_content": True,
            "risk_score_estimate": 70.0,
        })
        assert "POL_05" in res["matched_policy_codes"]
        assert "POL_06" in res["matched_policy_codes"]
        assert "POL_08" in res["matched_policy_codes"]
        assert "POL_09" in res["matched_policy_codes"]
        assert "POL_12" in res["matched_policy_codes"]
        assert res["final_decision"] == DECISION_REQUIRE_APPROVAL


def test_api_rate_limit_enforcement(app):
    with app.app_context():
        ev = security_agent.evaluate_request(
            actor_type=ACTOR_EMPLOYEE,
            actor_code="EMP_102",
            actor_role="FINANCIAL_ANALYST",
            user_permissions={"view_customer_documents"},
            required_permission="view_customer_documents",
            endpoint="/api/test-rate",
            method="GET",
            operation="API_QUERY",
            rate_limit_override=0,
        )
        assert ev["decision"] in {DECISION_RESTRICT, DECISION_BLOCK}
        assert "POL_07" in ev["policy_evaluation"]["matched_policy_codes"]
