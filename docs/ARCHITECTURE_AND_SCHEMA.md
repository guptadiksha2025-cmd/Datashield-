# DataShield Architecture, Database Schema & Security Policy Documentation

## 1. System Architecture

DataShield is structured into modular Flask Blueprints, SQLAlchemy ORM models, and domain security services coordinated by one central orchestration component: `DataShieldAdaptiveSecurityAgent`.

```
+-------------------------------------------------------------------+
|                      Web Portals (Flask UI)                       |
|  Customer Portal       Employee Workspace       Admin Panel       |
+------------+--------------------+--------------------+------------+
             |                    |                    |
             v                    v                    v
+-------------------------------------------------------------------+
|        Backend Route Authorization & CSRF / Rate Limiting         |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|               DataShieldAdaptiveSecurityAgent                     |
|  - Application Firewall & 12-Policy Engine                        |
|  - Financial Content Inspection & Sensitivity Detector            |
|  - Multi-Layer Prompt Injection & Hidden-Content Engine           |
|  - UBA (Login, Session, Access, Baselines, Sequence Correlation)  |
|  - Consented Keystroke Dynamics (Supplementary Timing Evidence)   |
|  - Honey-Token Detection                                          |
|  - Adaptive Risk Engine (0-100 Prototype Weights) + XAI           |
|  - Export Protection & Approval Workflow                          |
|  - AI Security Gateway & Output Validator                         |
|  - Append-Only Audit Logger & Notification Service                |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|   Single Source of Truth: SQLite (instance/datashield.db)         |
|   Controlled File Storage: storage/{originals,quarantine,         |
|                            processed,approved_exports,temporary}  |
+-------------------------------------------------------------------+
```

## 2. Database Schema (Normalized Relational Tables)

1. **Identity, Roles & Resources:** `roles`, `permissions`, `role_permissions`, `resources`, `customers`, `support_requests`, `employees`, `administrators`.
2. **Simulated Banking Ledger:** `accounts`, `beneficiaries`, `transactions` (with `idempotency_key` unique constraint and atomic balance updates).
3. **Document Processing & Inspection:** `documents`, `document_extractions`, `security_scans`, `prompt_injection_findings`, `sensitivity_findings`.
4. **Application Firewall & Policies:** `firewall_policies` (12 policies), `api_requests`, `firewall_events`, `policy_evaluation_results`.
5. **User Behaviour Analytics & Keystroke:** `login_events`, `sessions`, `data_access_events`, `behavioural_baselines`, `behavioural_anomalies`, `keystroke_baselines`, `keystroke_samples`.
6. **Risk, Explainability, Approvals, AI & Audit:** `risk_assessments`, `risk_contributions`, `security_alerts`, `honey_tokens`, `honey_token_events`, `approval_requests`, `ai_conversations`, `ai_messages`, `notifications`, `audit_logs`, `analyst_reviews`, `system_settings`.

## 3. Data Lifecycle & Retention Rules

- **Uploaded Documents:** Saved into `storage/originals/` with safe generated IDs (`DOC_...`). Clean verified documents move to `storage/processed/`; blocked, restricted, or fail-closed documents move to `storage/quarantine/`.
- **Approved Exports:** Generated in `storage/approved_exports/` only after firewall clearance or post-approval security recheck.
- **Audit Preservation:** `audit_logs`, `risk_assessments`, `analyst_reviews`, `approval_requests`, and `transactions` are never automatically deleted.
- **Database Persistence:** Startup checks schema & seeds missing core records idempotently without overwriting existing user registrations, balances, documents, or security events.
