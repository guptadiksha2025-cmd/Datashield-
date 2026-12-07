"""
Simulated Banking Service (Synthetic Accounts & Transactions).
Uses SQLite atomic transactions, Decimal arithmetic, idempotency keys,
and conditional atomic balance updates to prevent overdrafts, duplicate transfers,
inconsistent balances, and race conditions.
Never connects to real banking infrastructure.
"""
from decimal import Decimal, InvalidOperation
from sqlalchemy import update
from app.constants import ACTOR_CUSTOMER
from app.extensions import db
from app.models.account import Account, Beneficiary
from app.models.customer import Customer, SupportRequest
from app.models.transaction import Transaction
from app.services.audit_logger import record_audit
from app.services.notification_service import create_notification, notify_admins
from app.utils import generate_code, utcnow


def _parse_positive_amount(raw_amount) -> Decimal:
    try:
        amt = Decimal(str(raw_amount)).quantize(Decimal("0.01"))
    except (InvalidOperation, ValueError, TypeError):
        raise ValueError("Invalid monetary amount.")
    if amt <= Decimal("0.00"):
        raise ValueError("Amount must be greater than zero.")
    if amt > Decimal("10000000.00"):
        raise ValueError("Amount exceeds single-transaction prototype limit.")
    return amt


def execute_deposit(
    *,
    customer: Customer,
    account_id: int,
    raw_amount,
    description: str = "Simulated Cash/Online Deposit",
    idempotency_key: str | None = None,
) -> Transaction:
    amt = _parse_positive_amount(raw_amount)

    if idempotency_key:
        existing = Transaction.query.filter_by(idempotency_key=idempotency_key).first()
        if existing:
            return existing

    acct = Account.query.filter_by(id=account_id, customer_id=customer.id, status="ACTIVE").first()
    if not acct:
        raise PermissionError("Account not found or does not belong to authenticated customer.")

    # Atomic SQL balance increment
    res = db.session.execute(
        update(Account)
        .where(Account.id == acct.id, Account.customer_id == customer.id)
        .values(balance=Account.balance + amt)
    )
    if res.rowcount != 1:
        db.session.rollback()
        raise RuntimeError("Failed to update balance atomically.")

    db.session.refresh(acct)
    txn = Transaction(
        txn_reference=generate_code("TXN", 10),
        account_id=acct.id,
        txn_type="DEPOSIT",
        amount=amt,
        balance_after=acct.balance,
        counterparty_account="SELF_DEPOSIT",
        counterparty_name=customer.full_name,
        description=description[:255],
        idempotency_key=idempotency_key,
        status="COMPLETED",
        is_synthetic=True,
        created_at=utcnow(),
    )
    db.session.add(txn)
    create_notification(
        recipient_type=ACTOR_CUSTOMER,
        recipient_code=customer.customer_code,
        category="BANKING_TXN",
        severity="INFO",
        title=f"Deposit Credited: INR {amt:,.2f}",
        message=f"Account {acct.account_number_masked} credited INR {amt:,.2f}. New balance: INR {acct.balance:,.2f}.",
        related_ref=txn.txn_reference,
    )
    db.session.commit()
    return txn


def execute_withdrawal(
    *,
    customer: Customer,
    account_id: int,
    raw_amount,
    description: str = "Simulated Withdrawal",
    idempotency_key: str | None = None,
) -> Transaction:
    amt = _parse_positive_amount(raw_amount)

    if idempotency_key:
        existing = Transaction.query.filter_by(idempotency_key=idempotency_key).first()
        if existing:
            return existing

    acct = Account.query.filter_by(id=account_id, customer_id=customer.id, status="ACTIVE").first()
    if not acct:
        raise PermissionError("Account not found or does not belong to authenticated customer.")

    # Atomic conditional balance deduction (prevents overdrafts & race conditions)
    res = db.session.execute(
        update(Account)
        .where(
            Account.id == acct.id,
            Account.customer_id == customer.id,
            Account.balance >= amt,
        )
        .values(balance=Account.balance - amt)
    )
    if res.rowcount != 1:
        db.session.rollback()
        raise ValueError("Insufficient balance: overdrafts are not permitted.")

    db.session.refresh(acct)
    txn = Transaction(
        txn_reference=generate_code("TXN", 10),
        account_id=acct.id,
        txn_type="WITHDRAWAL",
        amount=amt,
        balance_after=acct.balance,
        counterparty_account="SELF_WITHDRAWAL",
        counterparty_name=customer.full_name,
        description=description[:255],
        idempotency_key=idempotency_key,
        status="COMPLETED",
        is_synthetic=True,
        created_at=utcnow(),
    )
    db.session.add(txn)
    create_notification(
        recipient_type=ACTOR_CUSTOMER,
        recipient_code=customer.customer_code,
        category="BANKING_TXN",
        severity="INFO",
        title=f"Withdrawal Completed: INR {amt:,.2f}",
        message=f"Account {acct.account_number_masked} debited INR {amt:,.2f}. New balance: INR {acct.balance:,.2f}.",
        related_ref=txn.txn_reference,
    )
    db.session.commit()
    return txn


def execute_fund_transfer(
    *,
    customer: Customer,
    from_account_id: int,
    to_account_number: str,
    raw_amount,
    description: str = "Simulated Fund Transfer",
    idempotency_key: str | None = None,
) -> Transaction:
    amt = _parse_positive_amount(raw_amount)
    target_num = (to_account_number or "").strip()
    if not target_num:
        raise ValueError("Destination account number is required.")

    if idempotency_key:
        existing = Transaction.query.filter_by(idempotency_key=idempotency_key).first()
        if existing:
            return existing

    src = Account.query.filter_by(id=from_account_id, customer_id=customer.id, status="ACTIVE").first()
    if not src:
        raise PermissionError("Source account not found or unauthorized.")
    if src.account_number == target_num:
        raise ValueError("Cannot transfer to the same source account.")

    # Atomic debit with overdraft guard
    debit_res = db.session.execute(
        update(Account)
        .where(
            Account.id == src.id,
            Account.customer_id == customer.id,
            Account.balance >= amt,
        )
        .values(balance=Account.balance - amt)
    )
    if debit_res.rowcount != 1:
        db.session.rollback()
        raise ValueError("Insufficient funds for transfer.")

    db.session.refresh(src)

    # Check if destination is an internal synthetic account
    dest_acct = Account.query.filter_by(account_number=target_num, status="ACTIVE").first()
    counterparty_name = dest_acct.customer.full_name if (dest_acct and dest_acct.customer) else "External Synthetic Beneficiary"

    out_txn = Transaction(
        txn_reference=generate_code("TXN", 10),
        account_id=src.id,
        txn_type="TRANSFER_OUT",
        amount=amt,
        balance_after=src.balance,
        counterparty_account=target_num,
        counterparty_name=counterparty_name,
        description=description[:255],
        idempotency_key=idempotency_key,
        status="COMPLETED",
        is_synthetic=True,
        created_at=utcnow(),
    )
    db.session.add(out_txn)

    if dest_acct:
        db.session.execute(
            update(Account)
            .where(Account.id == dest_acct.id)
            .values(balance=Account.balance + amt)
        )
        db.session.refresh(dest_acct)
        in_txn = Transaction(
            txn_reference=generate_code("TXN", 10),
            account_id=dest_acct.id,
            txn_type="TRANSFER_IN",
            amount=amt,
            balance_after=dest_acct.balance,
            counterparty_account=src.account_number_masked,
            counterparty_name=customer.full_name,
            description=f"Transfer from {customer.full_name}: {description}"[:255],
            status="COMPLETED",
            is_synthetic=True,
            created_at=utcnow(),
        )
        db.session.add(in_txn)
        create_notification(
            recipient_type=ACTOR_CUSTOMER,
            recipient_code=dest_acct.customer.customer_code,
            category="BANKING_TXN",
            severity="INFO",
            title=f"Transfer Received: INR {amt:,.2f}",
            message=f"Received INR {amt:,.2f} from {customer.full_name} into {dest_acct.account_number_masked}.",
            related_ref=in_txn.txn_reference,
        )

    create_notification(
        recipient_type=ACTOR_CUSTOMER,
        recipient_code=customer.customer_code,
        category="BANKING_TXN",
        severity="INFO",
        title=f"Transfer Sent: INR {amt:,.2f}",
        message=f"Transferred INR {amt:,.2f} to {target_num}. Remaining balance: INR {src.balance:,.2f}.",
        related_ref=out_txn.txn_reference,
    )
    record_audit(
        event_type="BANKING_FUND_TRANSFER",
        actor_type=ACTOR_CUSTOMER,
        actor_code=customer.customer_code,
        actor_role="CUSTOMER",
        resource_ref=src.account_number_masked,
        action_details=f"Simulated transfer of INR {amt:,.2f} to {target_num}",
        security_decision="ALLOW",
        commit=False,
    )
    db.session.commit()
    return out_txn


def add_beneficiary(
    *,
    customer: Customer,
    beneficiary_name: str,
    account_number: str,
    bank_name: str,
    ifsc_code: str,
    nickname: str = "",
) -> Beneficiary:
    acct_clean = account_number.strip()
    if not beneficiary_name.strip() or not acct_clean:
        raise ValueError("Beneficiary name and account number are required.")
    existing = Beneficiary.query.filter_by(customer_id=customer.id, account_number=acct_clean).first()
    if existing:
        raise ValueError("This beneficiary account is already saved.")
    b = Beneficiary(
        customer_id=customer.id,
        beneficiary_name=beneficiary_name.strip(),
        account_number=acct_clean,
        bank_name=bank_name.strip() or "DataShield Synthetic Bank",
        ifsc_code=ifsc_code.strip().upper() or "DSBK0001042",
        nickname=nickname.strip(),
        created_at=utcnow(),
    )
    db.session.add(b)
    db.session.commit()
    return b


def create_support_ticket(customer: Customer, subject: str, category: str, message: str) -> SupportRequest:
    if not subject.strip() or not message.strip():
        raise ValueError("Subject and message are required.")
    ticket = SupportRequest(
        ticket_code=generate_code("SUP", 8),
        customer_id=customer.id,
        subject=subject.strip()[:150],
        category=category.strip()[:60] or "General Banking",
        message=message.strip(),
        status="OPEN",
        created_at=utcnow(),
    )
    db.session.add(ticket)
    notify_admins(
        category="CUSTOMER_TICKET",
        title=f"New Ticket {ticket.ticket_code}: {ticket.subject}",
        message=f"Submitted by {customer.full_name} ({customer.customer_code}, {customer.department}): {ticket.message[:180]}",
        severity="MEDIUM",
        related_ref=ticket.ticket_code,
    )
    db.session.commit()
    return ticket
