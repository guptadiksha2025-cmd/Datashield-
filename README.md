# DataShield – AI-Powered Adaptive Financial Data Protection, Application Firewall and Prompt Injection Prevention System

> **Synthetic Demonstration Notice:** All customer profiles, bank accounts, balances, transactions, and sample financial documents in this repository are strictly synthetic demonstration data. DataShield never connects to live banking infrastructure or processes real customer records.

---

## 1. Project Objectives

Financial institutions manage highly confidential assets—customer profiles, bank account details, PAN/KYC identifiers, payment card data, salary records, and financial statements. **DataShield** integrates a realistic multi-portal banking application with a centralized backend security architecture to prevent unauthorized access, insider data exfiltration, malicious API requests, and direct/indirect prompt injection attacks.

Core guarantee:
> **No uploaded financial document may reach the AI Banking Assistant before DataShield completes its automatic security inspection and explicitly approves the document for AI processing (fail-closed enforcement).**

---

## 2. Application Architecture & Central Security Agent

Every protected operation passes through the **`DataShieldAdaptiveSecurityAgent`** (`app/services/security_agent.py`):

```
User Authentication → Session Creation → API Request → Permission Validation
→ Application Firewall & 12-Policy Engine → Content Inspection → UBA Analysis
→ Document Security & Prompt Injection Analysis → Keystroke Timing (Supplementary)
→ Context & Intent Analysis → Adaptive Risk Engine (0–100) → Explainable Decision (XAI)
→ ALLOW / WARN / REQUIRE_APPROVAL / RESTRICT / BLOCK
→ AI Security Gateway or Protected Resource → Append-Only Audit Logging → Admin Monitoring
```

### Module Distinction
- **Core DataShield Protection Pipeline:** Application Firewall, 12 Database Policies, Financial Content Inspection, Multi-Layer Prompt Injection Detection (Categories A–H + Hidden Content + Context/Intent Analysis), User Behaviour Analytics (Login/Session/Access/Baselines/Sequence Correlation), Adaptive Risk Scoring, Explainable AI, Export Protection, Approval Workflow, AI Security Gateway, and Output Validation.
- **Proposed Enhancements Integrated:** Consented Keystroke Dynamics (10 timing features, supplementary evidence), Synthetic Honey-Token Decoy Monitoring, and the 24-Scenario Real-Backend Security Simulator.
- **Optional External Integration:** OpenAI-compatible LLM endpoint (`LLM_API_KEY`, `LLM_API_BASE`, `LLM_MODEL`) with a clearly labelled deterministic offline fallback when no API key is configured.

---

## 3. Three Connected Portals

1. **Customer Banking Portal (`/customer/*`, `/banking/*`):**
   - Public pages (`/`, `/about`, `/services`, `/contact`), registration, login, lockout protection, and token-based password reset.
   - Account overview, atomic deposit, withdrawal (overdraft-prevented), fund transfer (idempotency-protected), beneficiary management, CSV statement download, support tickets, notifications, and **My Documents** (auto-scanned on upload; strict customer ownership).
2. **Employee Banking Workspace (`/employee/*`):**
   - Role-based employee access (`CSE`, `FINANCIAL_ANALYST`, `SENIOR_ANALYST`, `SECURITY_ANALYST`, `MANAGER`).
   - Customer directory search (with honey-token monitoring), document inbox, detailed scan/prompt-injection/sensitivity inspection, risk breakdown, **AI Financial Document Assistant** (strictly gated by the AI Security Gateway), protected export requests, and consented keystroke verification exercise.
3. **Administrator Security Control Panel (`/admin/*`, `/approvals/*`):**
   - Live SQLite KPIs and Chart.js analytics (`/admin/api/charts`), configuration of all 12 database-driven policies, security alert review & analyst overrides (preserving original automated decisions with mandatory override reasons), UBA & keystroke anomaly monitoring, 12-point XAI risk inspection, pending export approvals with post-approval recheck, user/role management, append-only audit logs, configurable prototype thresholds, and the **24-Scenario Security Simulator**.

---

## 4. All 12 Database-Driven Firewall Policies

| # | Code | Policy Name | Default Action | Mandatory |
|---|------|-------------|----------------|-----------|
| 1 | `POL_01` | Authentication and Role Authorization | `BLOCK` | Yes |
| 2 | `POL_02` | Resource Permission Enforcement (incl. Cross-Customer) | `BLOCK` | Yes |
| 3 | `POL_03` | Financial Data Sensitivity | `WARN` | No |
| 4 | `POL_04` | Sensitive Content Inspection | `WARN` | No |
| 5 | `POL_05` | Export Destination Protection | `REQUIRE_APPROVAL` | Yes |
| 6 | `POL_06` | Record Count and Bulk Access Protection | `REQUIRE_APPROVAL` | No |
| 7 | `POL_07` | API Rate Limiting | `RESTRICT` | Yes |
| 8 | `POL_08` | Off-Hours Security | `REQUIRE_APPROVAL` | No |
| 9 | `POL_09` | Unfamiliar Device and Context | `WARN` | No |
| 10 | `POL_10` | Behavioural Risk Protection (UBA + Honey-Tokens) | `RESTRICT` | No |
| 11 | `POL_11` | Prompt Injection and Malicious Content Protection | `BLOCK` | Yes |
| 12 | `POL_12` | High-Risk Export and Approval Protection | `REQUIRE_APPROVAL` | Yes |

---

## 5. Document Security, Prompt Injection Detection & AI Gateway

- **Supported Formats:** PDF (`PyMuPDF`), DOCX (`python-docx`), XLSX (`openpyxl`), CSV, TXT.
- **Hidden Content Detection:** PDF tiny fonts (`<5pt`), white-on-white text, off-page spans, annotations, and metadata; DOCX hidden runs (`vanish`), tiny/white text, comments, metadata; XLSX hidden sheets, hidden rows/columns, white cells, comments, metadata; zero-width/bidi Unicode anomalies.
- **Prompt Injection Categories (A–H):** Instruction Override (A), Role Manipulation (B), Confidential Info Extraction (C), System Prompt Extraction (D), Authentication Bypass (E), AI Tool Manipulation (F), Context Manipulation (G), Data Exfiltration (H).
- **Context & Intent Analyzer:** Distinguishes educational/policy discussions and benign financial phrasing from active imperative instructions.
- **AI Security Gateway (`app/services/ai_gateway.py`):** Only component permitted to call the LLM. Rejects `BLOCKED`, `RESTRICTED`, `FAILED`, or unscanned documents before any LLM request; wraps permitted document text inside `<UNTRUSTED_DOCUMENT_DATA>` tags; enforces zero database-write or banking-transaction capability; validates & masks output (`app/services/output_validator.py`).

---

## 6. Database Structure & Clean Storage

- **Single Source of Truth:** SQLite database at `instance/datashield.db` with foreign keys enabled (`PRAGMA foreign_keys=ON`) and WAL journaling across 39 normalized relational tables (`app/models/`).
- **Banking vs. Security Separation:** Customer/account/transaction tables are cleanly separated from `firewall_events`, `security_scans`, `prompt_injection_findings`, `risk_assessments`, and append-only `audit_logs`.
- **Controlled Storage:** Uploaded files are stored outside `static/` under `storage/originals/`, `storage/quarantine/`, `storage/processed/`, and `storage/approved_exports/` using safe generated filenames (`DOC_...`).
- **Persistence & Seeding:** Startup never drops or resets existing user data; `scripts/seed_data.py` is idempotent.

---

## 7. Installation & Running on Windows

### Option A: One-Click Windows Launcher
Double-click `run_windows.bat` or run in PowerShell/CMD:
```cmd
run_windows.bat
```
Then open **http://127.0.0.1:5000** in your browser.

### Option B: Manual Setup
```powershell
cd DataShield
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
python scripts\seed_data.py
python run.py
```

### Optional Real LLM Configuration (`.env`)
To connect a real OpenAI-compatible model, set `LLM_API_KEY`, `LLM_API_BASE`, and `LLM_MODEL` in `.env`. Leave `LLM_API_KEY` blank to run with the clearly labelled deterministic offline analyzer.

---

## 8. Demo Login Credentials (Synthetic Accounts)

Employee and Administrator portals enforce `@tueh.com` email authentication, 3-attempt 5-minute lockout, pending-registration admin approval, and a rotating security verification gate (`/access`) for employees.

| Portal | Role / Department | Email / Username | Password |
|--------|-------------------|------------------|----------|
| Admin | Security Administrator (`ADM_001`) | `admin@tueh.com` | `tueh123` |
| Employee | Finance Analyst (`TUEH002` · Finance) | `aarav@tueh.com` | `Aarav@123` |
| Employee | Branch Manager (`TUEH003` · Finance) | `ananya@tueh.com` | `Ananya@123` |
| Employee | Security Analyst (`TUEH004` · IT Security) | `rohan@tueh.com` | `Rohan@123` |
| Employee | Senior Analyst (`TUEH005` · Audit) | `ishita@tueh.com` | `Ishita@123` |
| Employee | Customer Service (`TUEH006` · Operations) | `kabir@tueh.com` | `Kabir@123` |
| Customer | Customer (`CUST_1001`) | `aarav` / `aarav.mehta@example.demo` | `Customer@1234` |
| Customer | Customer (`CUST_1002`) | `neha` / `neha.kapoor@example.demo` | `Customer@1234` |

### Integrated Honeytoken DLP & Scanner Features
- **Domain Workspace (`/employee/domain-workspace`):** 5 department datasets (`Finance`, `HR`, `IT Security`, `Operations`, `Audit`) with website-only `Admin_Review_Control` column, V14+V29 selection & edit-triggered 5-minute honeytoken locks, and unauthorized domain access locks.
- **Employee Profile Datasets (`/employee/profile`):** Excel `.xlsx` template & import, private domain dataset copy, website table builder, automatic hidden data-derived `SAMPLE-*` decoy registration, and direct prompt scanning.
- **Approval-Gated Domain Documents (`/domain-documents`):** Request admin approval, enter 10-minute one-time code, view in-browser without file download, and scan server-side.
- **120-Signature Prompt Scanner (`/prompt-scanner`) & Line-Level Document Classifier (`/document-scanner`):** Scans pasted text and uploaded XLSX/CSV/PDF/DOCX/TXT/PNG/JPG documents against 120 curated threat signatures (`DS-PI-001`..`DS-PI-120`) plus instruction rules and Unicode normalization.
- **Admin Honeytokens & Incident Unlock (`/admin/honeytokens`):** View all `REF-*`, `SAMPLE-*`, and `HT_*` honeytokens, lockdown unlock codes (`DS-XXXXXX`), pending document access codes, and release locked employee accounts.

---

## 9. Testing, Scenarios & Evaluation

Run the full automated test suite:
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
Run all 24 real backend scenarios via CLI (or inside `/admin/simulator`):
```powershell
.\.venv\Scripts\python.exe scripts\generate_scenarios.py
```
Run the synthetic prompt-injection detection benchmark (Precision, Recall, F1, FPR, Confusion Matrix, Latency):
```powershell
.\.venv\Scripts\python.exe scripts\run_evaluation.py
```

---

## 10. Known Limitations & Disclaimers

- **Prototype Calibration:** Risk weights, thresholds, and UBA deviation cutoffs are configurable prototype values, not production-calibrated banking parameters.
- **Heuristic & Pattern Limits:** No heuristic or rule-based detector guarantees 100% detection of every possible prompt injection or obfuscation attack.
- **OCR Scope:** In offline mode without Tesseract OCR configured, scanned image-only PDFs without an embedded text layer are reported under scan limitations rather than silently assumed clean.
- **Keystroke Dynamics:** Typing deviations are strictly supplementary behavioural evidence and are never treated as standalone proof of fraud; analysts can exclude samples due to keyboard or accessibility variance.
- **Not Production-Ready:** Built for demonstration, research evaluation, and academic/prototype assessment using synthetic financial records only.
