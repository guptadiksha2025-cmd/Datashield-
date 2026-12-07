"""
Department-Based Employee CSV Dataset Service.
Ensures every employee has at least three realistic, department-relevant CSV datasets
stored in the database and backed by real downloadable CSV files.
"""
import csv
import os
from pathlib import Path
from flask import current_app
from app.extensions import db
from app.models.resource import EmployeeDataset
from app.utils import generate_code, safe_json_dumps, safe_json_loads, utcnow


DEPARTMENT_DATASET_SPECS = {
    "Loans": [
        (
            "loans_applications.csv",
            "Loan Applications Register",
            "Active retail and SME loan applications with credit scores and approval status.",
            ["Application_ID", "Applicant_Name", "Loan_Type", "Amount_INR", "Tenure_Months", "Credit_Score", "Status"],
            [
                ["LN-2026-001", "Aarav Mehta", "Home Loan", "3500000", "240", "782", "Under Review"],
                ["LN-2026-002", "Neha Kapoor", "Business Loan", "1250000", "60", "745", "Approved"],
                ["LN-2026-003", "Siddharth Verma", "Personal Loan", "450000", "36", "710", "Pending KYC"],
                ["LN-2026-004", "Meera Deshmukh", "Education Loan", "900000", "84", "768", "Approved"],
                ["LN-2026-005", "Kunal Gupta", "Vehicle Loan", "650000", "48", "730", "Disbursed"],
            ],
        ),
        (
            "loans_emi_schedule.csv",
            "EMI Repayment Schedule",
            "Monthly loan installment schedule, principal/interest split, and overdue flags.",
            ["Schedule_ID", "Loan_Account", "Borrower", "EMI_INR", "Due_Date", "Payment_Status", "Days_Overdue"],
            [
                ["EMI-1001", "LNACCT-8801", "Aarav Mehta", "29450.00", "2026-12-10", "Paid", "0"],
                ["EMI-1002", "LNACCT-8802", "Neha Kapoor", "24800.00", "2026-12-12", "Scheduled", "0"],
                ["EMI-1003", "LNACCT-8803", "Dev Malhotra", "15200.00", "2026-12-01", "Overdue", "6"],
                ["EMI-1004", "LNACCT-8804", "Tara Iyer", "18900.00", "2026-12-15", "Scheduled", "0"],
                ["EMI-1005", "LNACCT-8805", "Arjun Kapoor", "32100.00", "2026-12-05", "Paid", "0"],
            ],
        ),
        (
            "loans_collateral_valuation.csv",
            "Collateral & Risk Valuation",
            "Secured loan collateral valuations, LTV ratios, and inspection verification status.",
            ["Collateral_ID", "Loan_Ref", "Asset_Type", "Appraised_INR", "LTV_Percent", "Valuation_Year", "Verified"],
            [
                ["COL-301", "LN-2026-001", "Residential Flat", "4800000", "72.9", "2026", "Yes"],
                ["COL-302", "LN-2026-002", "Commercial Shop", "2100000", "59.5", "2026", "Yes"],
                ["COL-303", "LN-2026-005", "Passenger Vehicle", "850000", "76.4", "2026", "Yes"],
                ["COL-304", "LN-2026-008", "Fixed Deposit Lien", "600000", "80.0", "2026", "Pending"],
                ["COL-305", "LN-2026-009", "Industrial Plot", "7500000", "64.0", "2026", "Yes"],
            ],
        ),
    ],
    "Accounts": [
        (
            "accounts_ledger.csv",
            "Savings & Current Account Ledger",
            "Departmental customer account balances, opening year, and account health status.",
            ["Account_Ref", "Customer_Name", "Account_Type", "Branch", "Opened_Year", "Balance_INR", "Status"],
            [
                ["ACCT-4091-1001", "Aarav Mehta", "SAVINGS", "Mumbai Fort", "2024", "185420.50", "ACTIVE"],
                ["ACCT-4091-1002", "Neha Kapoor", "CURRENT", "Bengaluru MG Rd", "2023", "420750.00", "ACTIVE"],
                ["ACCT-4091-1003", "Siddharth Verma", "SAVINGS", "Pune KP", "2025", "96300.75", "ACTIVE"],
                ["ACCT-4091-1004", "Nisha Pawar", "SAVINGS", "Ahmedabad", "2022", "64200.00", "ACTIVE"],
                ["ACCT-4091-1005", "Rohan Deshmukh", "CURRENT", "Mumbai HQ", "2026", "310500.00", "ACTIVE"],
            ],
        ),
        (
            "accounts_kyc_registry.csv",
            "KYC Verification Registry",
            "Masked identity verification status, risk tier, and last KYC review date.",
            ["KYC_ID", "Customer_Code", "PAN_Masked", "Document_Type", "Risk_Tier", "KYC_Status", "Review_Date"],
            [
                ["KYC-901", "CUST_1001", "AB***1234K", "PAN + Aadhaar", "Low", "VERIFIED", "2026-11-15"],
                ["KYC-902", "CUST_1002", "CD***5678M", "GST + PAN", "Medium", "VERIFIED", "2026-11-20"],
                ["KYC-903", "CUST_1003", "EF***9012P", "PAN + Passport", "Low", "VERIFIED", "2026-11-28"],
                ["KYC-904", "CUST_1004", "GH***3456Q", "PAN + Utility", "Low", "PENDING", "2026-12-02"],
                ["KYC-905", "CUST_1005", "IJ***7890R", "PAN + Voter ID", "Medium", "VERIFIED", "2026-12-04"],
            ],
        ),
        (
            "accounts_dormancy_alerts.csv",
            "Dormant & High-Value Accounts",
            "Monitoring sheet for inactive accounts and threshold balance alerts.",
            ["Record_ID", "Account_Ref", "Account_Type", "Last_Activity", "Balance_INR", "Alert_Flag", "Action_Required"],
            [
                ["DRM-01", "ACCT-4091-1011", "SAVINGS", "2025-02-14", "14200.00", "Dormant Watch", "Send KYC reminder"],
                ["DRM-02", "ACCT-4091-1012", "CURRENT", "2026-12-01", "980000.00", "High Value", "Quarterly review"],
                ["DRM-03", "ACCT-4091-1013", "SAVINGS", "2025-05-20", "8500.00", "Inactive 18m", "Verify contact"],
                ["DRM-04", "ACCT-4091-1014", "CURRENT", "2026-12-05", "1450000.00", "High Value", "Normal"],
                ["DRM-05", "ACCT-4091-1015", "SAVINGS", "2026-11-18", "42100.00", "Normal", "None"],
            ],
        ),
    ],
    "Customer Support": [
        (
            "support_escalations.csv",
            "Customer Escalation Log",
            "Priority support tickets, response times, and resolution summaries.",
            ["Case_ID", "Customer_Code", "Category", "Priority", "Assigned_Team", "Response_Mins", "Status"],
            [
                ["SUP-501", "CUST_1001", "Card Limit Update", "Medium", "Customer Support", "18", "RESOLVED"],
                ["SUP-502", "CUST_1002", "NEFT Settlement Delay", "High", "Customer Support", "12", "IN_PROGRESS"],
                ["SUP-503", "CUST_1003", "Mobile Banking Reset", "Low", "Customer Support", "25", "RESOLVED"],
                ["SUP-504", "CUST_1001", "Statement Request", "Low", "Customer Support", "10", "CLOSED"],
                ["SUP-505", "CUST_1002", "Beneficiary Verification", "Medium", "Customer Support", "15", "OPEN"],
            ],
        ),
        (
            "support_sla_tracker.csv",
            "Branch Service SLA Tracker",
            "Weekly customer ticket turnaround metrics and SLA compliance percentages.",
            ["Week", "Channel", "Total_Tickets", "Resolved_On_Time", "Avg_Handle_Mins", "SLA_Percent", "CSAT_Score"],
            [
                ["2026-W46", "Web Portal", "142", "138", "14.5", "97.2", "4.7"],
                ["2026-W47", "Phone Desk", "198", "189", "19.2", "95.5", "4.5"],
                ["2026-W48", "Branch Desk", "86", "84", "11.0", "97.7", "4.8"],
                ["2026-W49", "Web Portal", "164", "160", "13.2", "97.6", "4.8"],
                ["2026-W50", "Email Queue", "115", "110", "21.4", "95.7", "4.6"],
            ],
        ),
        (
            "support_dispute_records.csv",
            "Card & UPI Dispute Records",
            "Synthetic transaction dispute investigations and provisional credit status.",
            ["Dispute_ID", "Txn_Ref", "Channel", "Amount_INR", "Reason", "Provisional_Credit", "Resolution"],
            [
                ["DSP-201", "TXN-882101", "UPI", "2450.00", "Duplicate debit", "Issued", "Closed - Refunded"],
                ["DSP-202", "TXN-882144", "Debit Card", "8900.00", "POS timeout", "Pending", "Under Investigation"],
                ["DSP-203", "TXN-882198", "IMPS", "15000.00", "Failed credit", "Not Needed", "Reversed"],
                ["DSP-204", "TXN-882210", "UPI", "620.00", "Merchant cancel", "Issued", "Resolved"],
                ["DSP-205", "TXN-882255", "Debit Card", "4300.00", "ATM cash non-dispense", "Issued", "Resolved"],
            ],
        ),
    ],
    "Finance": [
        (
            "finance_invoice_ledger.csv",
            "Invoice & Cost-Centre Ledger",
            "Departmental invoices, payment statuses, and cost-centre allocations.",
            ["Invoice_ID", "Employee_ID", "Amount_INR", "Currency", "Payment_Status", "Cost_Center", "Review_Note"],
            [
                ["FIN-2026-0001", "TUEH002", "41200", "INR", "Pending", "CC-13", "Routine invoice verification"],
                ["FIN-2026-0002", "TUEH002", "15600", "INR", "Approved", "CC-41", "Vendor settlement approved"],
                ["FIN-2026-0003", "TUEH002", "3400", "INR", "Reconciled", "CC-23", "Matched against ledger"],
                ["FIN-2026-0004", "TUEH003", "24500", "INR", "Reconciled", "CC-79", "Quarterly audit verified"],
                ["FIN-2026-0005", "TUEH002", "7800", "INR", "Approved", "CC-64", "Cost centre confirmed"],
            ],
        ),
        (
            "finance_treasury_settlement.csv",
            "Treasury Settlement Summary",
            "Daily inter-branch liquidity and NEFT/RTGS settlement totals.",
            ["Batch_ID", "Settlement_Date", "Rail", "Total_Txns", "Gross_Volume_INR", "Net_Position_INR", "Status"],
            [
                ["TRS-101", "2026-12-03", "NEFT", "412", "18450000.00", "+1240000.00", "Settled"],
                ["TRS-102", "2026-12-04", "RTGS", "68", "42600000.00", "-850000.00", "Settled"],
                ["TRS-103", "2026-12-05", "IMPS", "920", "7840000.00", "+410000.00", "Settled"],
                ["TRS-104", "2026-12-06", "UPI", "3140", "11200000.00", "+620000.00", "Reconciled"],
                ["TRS-105", "2026-12-07", "NEFT", "385", "16920000.00", "+305000.00", "Pending Close"],
            ],
        ),
        (
            "finance_expense_reconciliation.csv",
            "Quarterly Expense Reconciliation",
            "Operating expenditure comparison against approved quarterly budget.",
            ["Expense_Code", "Category", "Quarter", "Budget_INR", "Actual_INR", "Variance_INR", "Approval_Status"],
            [
                ["EXP-Q4-01", "Cloud & Infrastructure", "Q4-2026", "450000", "432000", "+18000", "Approved"],
                ["EXP-Q4-02", "Compliance & Audit", "Q4-2026", "300000", "295000", "+5000", "Approved"],
                ["EXP-Q4-03", "Branch Operations", "Q4-2026", "620000", "610500", "+9500", "Reconciled"],
                ["EXP-Q4-04", "Staff Training", "Q4-2026", "150000", "142000", "+8000", "Approved"],
                ["EXP-Q4-05", "Security Operations", "Q4-2026", "500000", "488000", "+12000", "Reconciled"],
            ],
        ),
    ],
    "IT Security": [
        (
            "itsec_incidents.csv",
            "Endpoint Security Incidents",
            "IT Security alerts, affected endpoints, severity levels, and containment status.",
            ["Incident_ID", "Alert_Type", "Severity", "System_ID", "Owner", "Resolution_Status", "Notes"],
            [
                ["INC-0001", "Access Anomaly", "Medium", "SYS-896", "TUEH004", "Contained", "Token rotated"],
                ["INC-0002", "Endpoint Policy", "High", "SYS-692", "TUEH004", "Closed", "USB port disabled"],
                ["INC-0003", "Phishing Simulation", "Low", "SYS-506", "TUEH004", "Closed", "Reported by user"],
                ["INC-0004", "Firewall Rule Hit", "High", "SYS-204", "TUEH004", "Investigating", "Blocked outbound IP"],
                ["INC-0005", "Certificate Renewal", "Low", "SYS-455", "TUEH004", "Closed", "TLS renewed"],
            ],
        ),
        (
            "itsec_firewall_audit.csv",
            "Firewall & Access Audit",
            "Network and application firewall access rule verification matrix.",
            ["Rule_ID", "Service_Name", "Protocol", "Action", "Sensitivity", "Last_Reviewed", "Compliant"],
            [
                ["FW-101", "AI Security Gateway", "HTTPS", "RESTRICTED", "HIGHLY_SENSITIVE", "2026-12-01", "Yes"],
                ["FW-102", "Customer Banking API", "HTTPS", "ALLOW_AUTH", "CONFIDENTIAL", "2026-12-01", "Yes"],
                ["FW-103", "External USB Export", "LOCAL", "REQUIRE_APPROVAL", "HIGHLY_SENSITIVE", "2026-12-02", "Yes"],
                ["FW-104", "Admin Control Plane", "HTTPS", "ADMIN_ONLY", "HIGHLY_SENSITIVE", "2026-12-03", "Yes"],
                ["FW-105", "Legacy Telnet", "TCP/23", "BLOCK", "INTERNAL", "2026-12-04", "Yes"],
            ],
        ),
        (
            "itsec_patch_tracker.csv",
            "Vulnerability Patch Tracker",
            "System patching status across banking servers and analyst workstations.",
            ["Asset_ID", "Hostname", "OS_Version", "CVE_Ref", "Severity", "Patch_Status", "Verified_Date"],
            [
                ["AST-01", "core-bank-app-01", "Linux 6.8", "CVE-2026-1102", "High", "Patched", "2026-12-01"],
                ["AST-02", "doc-scanner-02", "Linux 6.8", "CVE-2026-1145", "Medium", "Patched", "2026-12-02"],
                ["AST-03", "branch-ws-014", "Windows 11", "CVE-2026-0988", "High", "Patched", "2026-12-03"],
                ["AST-04", "audit-vault-01", "Linux 6.8", "CVE-2026-1201", "Low", "Scheduled", "2026-12-06"],
                ["AST-05", "ai-gateway-01", "Linux 6.8", "CVE-2026-1230", "Critical", "Patched", "2026-12-05"],
            ],
        ),
    ],
    "Audit": [
        (
            "audit_control_findings.csv",
            "Internal Control Findings",
            "Quarterly internal audit findings across change management and access control.",
            ["Audit_ID", "Control_Area", "Finding_Count", "Severity", "Quarter", "Audit_Status", "Owner"],
            [
                ["AUD-0001", "Change Management", "4", "Medium", "Q4-2026", "Remediated", "TUEH005"],
                ["AUD-0002", "Vendor Risk", "1", "Low", "Q4-2026", "Closed", "TUEH005"],
                ["AUD-0003", "Access Control", "2", "High", "Q4-2026", "In Review", "TUEH005"],
                ["AUD-0004", "Data Retention", "0", "None", "Q4-2026", "Closed", "TUEH005"],
                ["AUD-0005", "Export Approvals", "1", "Medium", "Q4-2026", "Remediated", "TUEH005"],
            ],
        ),
        (
            "audit_compliance_exceptions.csv",
            "Compliance Exception Register",
            "Approved temporary exceptions with expiry dates and compensating controls.",
            ["Exception_ID", "Policy_Ref", "Department", "Risk_Rating", "Expiry_Date", "Compensating_Control", "Status"],
            [
                ["EXC-01", "POL_08", "Operations", "Low", "2026-12-31", "Supervisor sign-off", "Active"],
                ["EXC-02", "POL_06", "Finance", "Medium", "2026-12-20", "Dual approval", "Active"],
                ["EXC-03", "POL_09", "Loans", "Low", "2026-12-15", "Keystroke check", "Closed"],
                ["EXC-04", "POL_05", "Accounts", "Medium", "2027-01-15", "Vault-only export", "Active"],
                ["EXC-05", "POL_03", "Audit", "Low", "2026-12-30", "Masked PII output", "Active"],
            ],
        ),
        (
            "audit_vendor_risk_log.csv",
            "Vendor Risk Audit Log",
            "Third-party vendor security assessments and SOC2 review dates.",
            ["Vendor_ID", "Vendor_Name", "Service_Category", "SOC2_Valid", "Risk_Score", "Next_Review", "Status"],
            [
                ["VND-101", "ClearLedger Systems", "Core Reconciliation", "Yes", "18", "2027-03-01", "Approved"],
                ["VND-102", "VaultPrint Docs", "Statement Archival", "Yes", "24", "2027-02-15", "Approved"],
                ["VND-103", "PayRail Connect", "NEFT Gateway", "Yes", "15", "2027-04-10", "Approved"],
                ["VND-104", "SwiftOCR Cloud", "Document OCR", "Pending", "42", "2026-12-28", "Restricted"],
                ["VND-105", "MetroCourier India", "Card Dispatch", "Yes", "22", "2027-01-30", "Approved"],
            ],
        ),
    ],
    "Operations": [
        (
            "ops_daily_dispatch.csv",
            "Daily Branch Dispatch Log",
            "Branch processing queues, batch unit counts, and site statuses.",
            ["Operation_ID", "Process", "Units", "Site_Code", "Shift", "Status", "Supervisor"],
            [
                ["OPS-0001", "Inventory Reconciliation", "287", "SITE-3", "Day", "Completed", "TUEH006"],
                ["OPS-0002", "Quality Check", "311", "SITE-4", "Day", "Running", "TUEH006"],
                ["OPS-0003", "Cheque Clearing", "743", "SITE-1", "Day", "Completed", "TUEH006"],
                ["OPS-0004", "KYC Packet Dispatch", "403", "SITE-2", "Day", "Queued", "TUEH006"],
                ["OPS-0005", "Card Batch Dispatch", "517", "SITE-2", "Evening", "Completed", "TUEH006"],
            ],
        ),
        (
            "ops_atm_cash_replenishment.csv",
            "ATM Cash Replenishment Sheet",
            "Branch ATM cassette balances and scheduled cash loading logs.",
            ["ATM_ID", "Location", "Current_Cash_INR", "Load_Amount_INR", "Custodian", "Last_Audit", "Status"],
            [
                ["ATM-MUM-01", "Fort Main Branch", "1240000", "800000", "Vault Team A", "2026-12-06", "Healthy"],
                ["ATM-MUM-04", "Bandra West", "420000", "1000000", "Vault Team B", "2026-12-06", "Load Scheduled"],
                ["ATM-PUN-02", "Koregaon Park", "980000", "0", "Vault Team C", "2026-12-05", "Healthy"],
                ["ATM-BLR-03", "MG Road", "310000", "1200000", "Vault Team D", "2026-12-06", "Low Cash Alert"],
                ["ATM-DEL-01", "Connaught Place", "1560000", "0", "Vault Team E", "2026-12-06", "Healthy"],
            ],
        ),
        (
            "ops_clearing_queue.csv",
            "Clearing Queue Operations",
            "Daily interbank clearing batch tracking and exception resolution.",
            ["Clearing_ID", "Instrument_Type", "Item_Count", "Total_Value_INR", "CutOff_Time", "Exceptions", "Status"],
            [
                ["CLR-701", "CTS Cheque", "218", "4820000.00", "14:00", "1", "Cleared"],
                ["CLR-702", "NACH Mandate", "1450", "9150000.00", "16:00", "0", "Cleared"],
                ["CLR-703", "DD Settlement", "42", "1640000.00", "17:00", "0", "In Progress"],
                ["CLR-704", "ECS Credit", "630", "3290000.00", "18:00", "2", "Reviewing"],
                ["CLR-705", "CTS Cheque", "195", "4110000.00", "19:00", "0", "Queued"],
            ],
        ),
    ],
    "HR": [
        (
            "hr_leave_attendance.csv",
            "Employee Leave & Attendance",
            "Departmental leave requests, approval statuses, and attendance metrics.",
            ["Record_ID", "Employee_ID", "Leave_Type", "Leave_Days", "Review_Status", "HR_Case", "Quarter"],
            [
                ["HR-0001", "TUEH002", "Annual", "3", "Approved", "HRCASE-8886", "Q4-2026"],
                ["HR-0002", "TUEH003", "Training", "2", "Approved", "HRCASE-3697", "Q4-2026"],
                ["HR-0003", "TUEH004", "Sick", "1", "Approved", "HRCASE-5345", "Q4-2026"],
                ["HR-0004", "TUEH005", "Annual", "4", "Pending", "HRCASE-8973", "Q4-2026"],
                ["HR-0005", "TUEH006", "Casual", "2", "Approved", "HRCASE-4566", "Q4-2026"],
            ],
        ),
        (
            "hr_training_tracker.csv",
            "Training & Certification Tracker",
            "Mandatory security awareness and banking compliance certifications.",
            ["Training_ID", "Course_Name", "Department", "Completion_Rate", "Due_Date", "Mandatory", "Status"],
            [
                ["TRN-01", "Prompt Injection & AI Safety", "All", "96%", "2026-12-20", "Yes", "On Track"],
                ["TRN-02", "Data Privacy & KYC Handling", "Accounts", "100%", "2026-12-10", "Yes", "Completed"],
                ["TRN-03", "Credit Risk & Lending Policy", "Loans", "92%", "2026-12-18", "Yes", "On Track"],
                ["TRN-04", "Incident Response Drill", "IT Security", "100%", "2026-12-05", "Yes", "Completed"],
                ["TRN-05", "DLP & Honeytoken Awareness", "Operations", "94%", "2026-12-22", "Yes", "On Track"],
            ],
        ),
        (
            "hr_onboarding_compliance.csv",
            "Onboarding Compliance Records",
            "New employee background verification and `@tueh.com` access provisioning.",
            ["Onboard_ID", "Employee_Code", "Department", "BGV_Status", "Email_Provisioned", "Security_Briefing", "Status"],
            [
                ["ONB-11", "TUEH002", "Finance", "Cleared", "Yes", "Completed", "ACTIVE"],
                ["ONB-12", "TUEH003", "Loans", "Cleared", "Yes", "Completed", "ACTIVE"],
                ["ONB-13", "TUEH004", "IT Security", "Cleared", "Yes", "Completed", "ACTIVE"],
                ["ONB-14", "TUEH005", "Audit", "Cleared", "Yes", "Completed", "ACTIVE"],
                ["ONB-15", "TUEH006", "Customer Support", "Cleared", "Yes", "Completed", "ACTIVE"],
            ],
        ),
    ],
}


def datasets_dir() -> Path:
    p = Path(current_app.config["DATA_DIR"]) / "datasets"
    p.mkdir(parents=True, exist_ok=True)
    return p


def ensure_department_datasets() -> None:
    """Idempotently ensure every department has at least 3 CSV files and EmployeeDataset rows."""
    ddir = datasets_dir()
    for dept, specs in DEPARTMENT_DATASET_SPECS.items():
        for filename, title, desc, headers, rows in specs:
            fpath = ddir / filename
            if not fpath.exists():
                with open(fpath, "w", newline="", encoding="utf-8") as fh:
                    writer = csv.writer(fh)
                    writer.writerow(headers)
                    writer.writerows(rows)

            existing = EmployeeDataset.query.filter_by(filename=filename, department=dept).first()
            if not existing:
                db.session.add(
                    EmployeeDataset(
                        dataset_code=generate_code("DS", 6),
                        title=title,
                        department=dept,
                        description=desc,
                        filename=filename,
                        row_count=len(rows),
                        columns_json=safe_json_dumps(headers),
                        is_synthetic=True,
                        created_by="SYSTEM",
                        created_at=utcnow(),
                    )
                )
    db.session.commit()


def get_datasets_for_department(department: str) -> list[EmployeeDataset]:
    dept = (department or "").strip()
    items = EmployeeDataset.query.filter_by(department=dept).order_by(EmployeeDataset.id.asc()).all()
    if len(items) < 3:
        ensure_department_datasets()
        items = EmployeeDataset.query.filter_by(department=dept).order_by(EmployeeDataset.id.asc()).all()
    return items


def read_dataset_csv(dataset: EmployeeDataset) -> tuple[list[str], list[dict]]:
    fpath = datasets_dir() / dataset.filename
    if not fpath.exists():
        return safe_json_loads(dataset.columns_json, []), []
    with open(fpath, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)
        cols = list(reader.fieldnames or safe_json_loads(dataset.columns_json, []))
        return cols, rows


def save_new_dataset(
    *,
    title: str,
    department: str,
    description: str,
    csv_text: str,
    created_by: str = "ADMIN",
) -> EmployeeDataset:
    rows = list(csv.reader(csv_text.splitlines()))
    if len(rows) < 2:
        raise ValueError("Dataset CSV must contain a header row and at least one data row.")
    headers = [h.strip() or f"Col_{i+1}" for i, h in enumerate(rows[0])]
    data_rows = rows[1:]
    safe_slug = "".join(c if c.isalnum() else "_" for c in title.lower()).strip("_")[:40] or "dataset"
    filename = f"{safe_slug}_{generate_code('f', 4).lower()}.csv"
    fpath = datasets_dir() / filename
    with open(fpath, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        writer.writerows(data_rows)

    ds = EmployeeDataset(
        dataset_code=generate_code("DS", 6),
        title=title.strip()[:140],
        department=department.strip(),
        description=description.strip()[:255],
        filename=filename,
        row_count=len(data_rows),
        columns_json=safe_json_dumps(headers),
        is_synthetic=False,
        created_by=created_by,
        created_at=utcnow(),
    )
    db.session.add(ds)
    db.session.commit()
    return ds
