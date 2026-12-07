"""Central model registry ensuring SQLAlchemy metadata includes every table."""
from app.models.resource import Role, Permission, RolePermission, Resource, EmployeeDataset
from app.models.customer import Customer, SupportRequest
from app.models.employee import Employee, Administrator
from app.models.account import Account, Beneficiary
from app.models.transaction import Transaction
from app.models.document import Document, DocumentExtraction
from app.models.security import (
    SecurityScan,
    PromptInjectionFinding,
    SensitivityFinding,
    SecurityAlert,
    HoneyToken,
    HoneyTokenEvent,
)
from app.models.policy import (
    FirewallPolicy,
    APIRequest,
    ApplicationFirewallEvent,
    PolicyEvaluationResult,
)
from app.models.session import LoginEvent, Session, DataAccessEvent
from app.models.behaviour import BehaviouralBaseline, BehaviouralAnomaly
from app.models.keystroke import KeystrokeBaseline, KeystrokeSample
from app.models.risk import RiskAssessment, RiskContribution
from app.models.audit import (
    ApprovalRequest,
    AIConversation,
    AIMessage,
    Notification,
    AuditLog,
    AnalystReview,
    SystemSetting,
)

__all__ = [
    "Role",
    "Permission",
    "RolePermission",
    "Resource",
    "Customer",
    "SupportRequest",
    "Employee",
    "Administrator",
    "Account",
    "Beneficiary",
    "Transaction",
    "Document",
    "DocumentExtraction",
    "SecurityScan",
    "PromptInjectionFinding",
    "SensitivityFinding",
    "SecurityAlert",
    "HoneyToken",
    "HoneyTokenEvent",
    "FirewallPolicy",
    "APIRequest",
    "ApplicationFirewallEvent",
    "PolicyEvaluationResult",
    "LoginEvent",
    "Session",
    "DataAccessEvent",
    "BehaviouralBaseline",
    "BehaviouralAnomaly",
    "KeystrokeBaseline",
    "KeystrokeSample",
    "RiskAssessment",
    "RiskContribution",
    "ApprovalRequest",
    "AIConversation",
    "AIMessage",
    "Notification",
    "AuditLog",
    "AnalystReview",
    "SystemSetting",
]
