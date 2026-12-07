"""End-to-End Integration Tests across Customer, Employee, Approval, and Admin Portals."""
import io
from app.models.document import Document
from app.models.risk import RiskAssessment


def test_full_web_portal_workflows_and_persistence(client, app):
    # 1. Public pages render cleanly
    for path in ("/", "/about", "/services", "/contact"):
        assert client.get(path).status_code == 200

    # 2. Customer registers with bank name, year, and department -> auto-assigned to department employee
    r_reg = client.post(
        "/auth/customer/register",
        data={
            "full_name": "Integration Customer",
            "username": "integ_cust",
            "email": "integ@example.demo",
            "phone": "+91-9899001122",
            "address": "101 Bank Street",
            "bank_name": "National Demo Bank",
            "account_year": "2026",
            "department": "Loans",
            "account_type": "SAVINGS",
            "password": "Password@123",
        },
        follow_redirects=True,
    )
    assert r_reg.status_code == 200
    assert b"Registration successful" in r_reg.data

    r_login = client.post(
        "/auth/login",
        data={"identifier": "integ_cust", "password": "Password@123"},
        follow_redirects=True,
    )
    assert r_login.status_code == 200
    assert b"Integration Customer" in r_login.data
    assert b"Loans" in r_login.data

    # Customer submits a support ticket
    r_tkt = client.post(
        "/customer/support",
        data={"subject": "Loan EMI Schedule Query", "category": "Loans", "message": "Please share my EMI breakdown."},
        follow_redirects=True,
    )
    assert r_tkt.status_code == 200
    assert b"Ticket Reference" in r_tkt.data

    # 3. Customer uploads a clean financial document -> auto-scanned
    clean_bytes = io.BytesIO(b"Salary Slip\nNet Salary: INR 88000\nPAN: ABCDE1234K\n")
    r_up = client.post(
        "/documents/upload",
        data={
            "category": "Salary Slip / Income Proof",
            "description": "Integration test clean slip",
            "document_file": (clean_bytes, "integ_salary.txt"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert r_up.status_code == 200
    assert b"APPROVED_FOR_AI" in r_up.data

    with app.app_context():
        uploaded_doc = Document.query.filter_by(original_filename="integ_salary.txt").first()
        assert uploaded_doc is not None
        doc_code = uploaded_doc.document_code

    client.get("/auth/logout", follow_redirects=True)

    # 4. Employee logs in with @tueh.com email, passes security gate, inspects document, queries AI gateway, and requests export
    r_emp = client.post(
        "/auth/employee/login",
        data={"email": "aarav@tueh.com", "password": "Aarav@123"},
        follow_redirects=True,
    )
    assert r_emp.status_code == 200
    q_resp = client.get("/api/security-question").get_json()
    assert q_resp["ok"] is True
    q_text = q_resp["question"].lower()
    ans_map = {
        "blue": "blue",
        "green": "green",
        "amber": "amber",
        "silver": "silver",
        "red": "red",
        "first word": "north",
        "second word": "star",
    }
    ans = next(v for k, v in ans_map.items() if k in q_text)
    v_resp = client.post("/api/verify-access", json={"answer": ans}).get_json()
    assert v_resp["ok"] is True

    r_dash = client.get("/employee/dashboard")
    assert r_dash.status_code == 200
    assert b"Employee Operations Workspace" in r_dash.data

    assert client.get(f"/employee/documents/{doc_code}").status_code == 200
    r_ai = client.post(
        "/assistant/query",
        data={"document_code": doc_code, "question": "Summarize salary information."},
        follow_redirects=True,
    )
    assert r_ai.status_code == 200
    assert b"OFFLINE FALLBACK ANALYSIS" in r_ai.data

    r_exp = client.post(
        "/employee/exports",
        data={
            "document_code": doc_code,
            "destination": "EXTERNAL_UNREGISTERED_USB",
            "record_count": "120",
            "simulate_unfamiliar_device": "1",
        },
        follow_redirects=True,
    )
    assert r_exp.status_code == 200
    assert b"approval" in r_exp.data.lower()

    client.get("/auth/logout", follow_redirects=True)

    # 5. Admin logs in with admin@tueh.com, checks simplified dashboard (no charts API), alerts, tickets, employees, customers, datasets
    r_adm = client.post(
        "/auth/login",
        data={"identifier": "admin@tueh.com", "password": "tueh123"},
        follow_redirects=True,
    )
    assert r_adm.status_code == 200
    assert b"DataShield Unified Security" in r_adm.data
    assert b"Loan EMI Schedule Query" in r_adm.data
    assert client.get("/admin/api/charts").status_code == 404
    assert client.get("/prompt-scanner").status_code == 404
    assert client.get("/admin/alerts").status_code == 200
    assert client.get("/admin/employees").status_code == 200
    assert client.get("/admin/customers").status_code == 200
    assert client.get("/admin/tickets").status_code == 200
    assert client.get("/admin/datasets").status_code == 200
    assert client.get("/admin/policies").status_code == 200
    assert client.get("/admin/audit").status_code == 200

    with app.app_context():
        assert RiskAssessment.query.count() >= 2
