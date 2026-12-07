"""Authentication, Authorization, Lockout, Banking Transactions, and Persistence Tests."""
from decimal import Decimal
from app.constants import ACTOR_CUSTOMER, ACTOR_EMPLOYEE
from app.models.account import Account
from app.models.customer import Customer
from app.models.document import Document
from app.services.authentication import (
    authenticate_actor,
    create_password_reset_token,
    register_customer,
    reset_password_with_token,
)
from app.services.banking_service import execute_deposit, execute_fund_transfer, execute_withdrawal


def test_customer_registration_and_password_hashing(app):
    with app.app_context():
        cust = register_customer(
            full_name="Test User",
            email="test.user@example.demo",
            username="testuser99",
            password="StrongPass@99",
        )
        assert cust.password_hash != "StrongPass@99"
        assert cust.password_hash.startswith("$argon2")
        res = authenticate_actor(portal_type=ACTOR_CUSTOMER, username_or_email="testuser99", password="StrongPass@99")
        assert res["ok"] is True


def test_account_lockout_and_password_reset(app):
    with app.app_context():
        for _ in range(5):
            r = authenticate_actor(portal_type=ACTOR_CUSTOMER, username_or_email="aarav", password="WrongPassword")
            assert r["ok"] is False
        locked = authenticate_actor(portal_type=ACTOR_CUSTOMER, username_or_email="aarav", password="Customer@1234")
        assert locked["ok"] is False
        assert "locked" in locked["error"].lower()

        token = create_password_reset_token("aarav.mehta@example.demo")
        assert token is not None
        assert reset_password_with_token(token, "NewPass@1234") is True
        ok = authenticate_actor(portal_type=ACTOR_CUSTOMER, username_or_email="aarav", password="NewPass@1234")
        assert ok["ok"] is True


def test_atomic_banking_operations_and_overdraft_prevention(app):
    with app.app_context():
        c1 = Customer.query.filter_by(customer_code="CUST_1001").first()
        c2 = Customer.query.filter_by(customer_code="CUST_1002").first()
        a1 = Account.query.filter_by(customer_id=c1.id).first()
        a2 = Account.query.filter_by(customer_id=c2.id).first()
        start1 = Decimal(a1.balance)
        start2 = Decimal(a2.balance)

        execute_deposit(customer=c1, account_id=a1.id, raw_amount="5000.00", idempotency_key="DEP_IDEM_1")
        # Duplicate idempotency key must NOT double-credit
        execute_deposit(customer=c1, account_id=a1.id, raw_amount="5000.00", idempotency_key="DEP_IDEM_1")
        assert Account.query.get(a1.id).balance == start1 + Decimal("5000.00")

        execute_withdrawal(customer=c1, account_id=a1.id, raw_amount="1000.00")
        assert Account.query.get(a1.id).balance == start1 + Decimal("4000.00")

        # Overdraft attempt must fail
        try:
            execute_withdrawal(customer=c1, account_id=a1.id, raw_amount="99999999.00")
            assert False, "Expected overdraft rejection"
        except ValueError:
            pass

        # Transfer between customers
        execute_fund_transfer(customer=c1, from_account_id=a1.id, to_account_number=a2.account_number, raw_amount="2000.00")
        assert Account.query.get(a1.id).balance == start1 + Decimal("2000.00")
        assert Account.query.get(a2.id).balance == start2 + Decimal("2000.00")


def test_cross_customer_and_role_authorization(client, app):
    # Unauthenticated access to employee/admin portals must redirect or reject
    resp = client.get("/admin/dashboard")
    assert resp.status_code in (302, 401)
    resp_api = client.post("/api/firewall/evaluate", json={})
    assert resp_api.status_code == 401

    # Customer cannot view another customer's document
    with app.app_context():
        c2 = Customer.query.filter_by(customer_code="CUST_1002").first()
        doc_c2 = Document.query.filter_by(customer_id=c2.id).first()
        doc_code = doc_c2.document_code

    client.post("/auth/customer/login", data={"username": "aarav", "password": "Customer@1234"}, follow_redirects=True)
    resp_cross = client.get(f"/documents/{doc_code}/download")
    assert resp_cross.status_code == 403
    resp_emp = client.get("/employee/dashboard")
    assert resp_emp.status_code in (302, 403)
