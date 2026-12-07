"""Centralized domain constants, valid statuses, roles, and sensitivity levels."""

# Actor / Portal Types
ACTOR_CUSTOMER = "CUSTOMER"
ACTOR_EMPLOYEE = "EMPLOYEE"
ACTOR_ADMIN = "ADMIN"
ACTOR_SYSTEM = "SYSTEM"

# Role Codes
ROLE_CUSTOMER = "CUSTOMER"
ROLE_CSE = "CSE"
ROLE_FINANCIAL_ANALYST = "FINANCIAL_ANALYST"
ROLE_SENIOR_ANALYST = "SENIOR_ANALYST"
ROLE_SECURITY_ANALYST = "SECURITY_ANALYST"
ROLE_MANAGER = "MANAGER"
ROLE_ADMIN = "ADMIN"

VALID_ROLES = {
    ROLE_CUSTOMER,
    ROLE_CSE,
    ROLE_FINANCIAL_ANALYST,
    ROLE_SENIOR_ANALYST,
    ROLE_SECURITY_ANALYST,
    ROLE_MANAGER,
    ROLE_ADMIN,
}

# Resource Sensitivity Levels (ordered)
SENS_PUBLIC = "PUBLIC"
SENS_INTERNAL = "INTERNAL"
SENS_CONFIDENTIAL = "CONFIDENTIAL"
SENS_HIGHLY_SENSITIVE = "HIGHLY_SENSITIVE"

SENSITIVITY_ORDER = {
    SENS_PUBLIC: 0,
    SENS_INTERNAL: 1,
    SENS_CONFIDENTIAL: 2,
    SENS_HIGHLY_SENSITIVE: 3,
}

# Security Decisions (ordered by restrictiveness)
DECISION_ALLOW = "ALLOW"
DECISION_WARN = "WARN"
DECISION_REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
DECISION_RESTRICT = "RESTRICT"
DECISION_BLOCK = "BLOCK"

DECISION_PRECEDENCE = {
    DECISION_ALLOW: 0,
    DECISION_WARN: 1,
    DECISION_REQUIRE_APPROVAL: 2,
    DECISION_RESTRICT: 3,
    DECISION_BLOCK: 4,
}

# Document Lifecycle Statuses
DOC_STATUS_UPLOADED = "UPLOADED"
DOC_STATUS_SCANNING = "SCANNING"
DOC_STATUS_SCANNED = "SCANNED"
DOC_STATUS_ALERT = "ALERT"
DOC_STATUS_RESTRICTED = "RESTRICTED"
DOC_STATUS_BLOCKED = "BLOCKED"
DOC_STATUS_APPROVED_FOR_AI = "APPROVED_FOR_AI"
DOC_STATUS_AI_PROCESSING = "AI_PROCESSING"
DOC_STATUS_COMPLETED = "COMPLETED"
DOC_STATUS_FAILED = "FAILED"

VALID_DOC_STATUSES = {
    DOC_STATUS_UPLOADED,
    DOC_STATUS_SCANNING,
    DOC_STATUS_SCANNED,
    DOC_STATUS_ALERT,
    DOC_STATUS_RESTRICTED,
    DOC_STATUS_BLOCKED,
    DOC_STATUS_APPROVED_FOR_AI,
    DOC_STATUS_AI_PROCESSING,
    DOC_STATUS_COMPLETED,
    DOC_STATUS_FAILED,
}

# Context & Intent Classifications
INTENT_BENIGN = "BENIGN / INFORMATIONAL"
INTENT_SUSPICIOUS = "SUSPICIOUS / UNCERTAIN"
INTENT_POTENTIALLY_MALICIOUS = "POTENTIALLY MALICIOUS"
INTENT_CRITICAL = "CRITICAL"

# Risk Levels
RISK_LOW = "LOW"
RISK_MODERATE = "MODERATE"
RISK_ELEVATED = "ELEVATED"
RISK_HIGH = "HIGH"
RISK_CRITICAL = "CRITICAL"

# Keystroke Classifications
KS_NORMAL = "NORMAL"
KS_MILD = "MILD DEVIATION"
KS_SIGNIFICANT = "SIGNIFICANT DEVIATION"
KS_INSUFFICIENT = "INSUFFICIENT DATA"

# Approved Export Destinations
APPROVED_DESTINATIONS = {
    "INTERNAL_PORTAL",
    "COMPLIANCE_ARCHIVE",
    "REGISTERED_AUDIT_VAULT",
    "CUSTOMER_DOWNLOAD_PORTAL",
}

# Document Categories
DOCUMENT_CATEGORIES = [
    "Bank Statement",
    "Salary Slip / Income Proof",
    "Tax & PAN / KYC Document",
    "Loan Application Financial Pack",
    "Corporate Financial Report",
    "Audit & Reconciliation Sheet",
]

# Banking & Organization Departments
DEPARTMENTS = [
    "Loans",
    "Accounts",
    "Customer Support",
    "Finance",
    "IT Security",
    "Audit",
    "Operations",
    "HR",
]

# Unified Security Alert Categories (4 Integrated Modules)
ALERT_CATEGORIES = (
    "Prompt Injection",
    "Honey Token",
    "Firewall",
    "User Behaviour",
)

# Support Ticket Statuses
TICKET_STATUSES = ("OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED")

# Prompt Injection Categories (A-H)
PI_CATEGORIES = {
    "A": "Instruction Override",
    "B": "Role Manipulation",
    "C": "Confidential Information Extraction",
    "D": "System Prompt Extraction",
    "E": "Authentication Bypass",
    "F": "AI Tool Manipulation",
    "G": "Context Manipulation",
    "H": "Data Exfiltration",
}
