"""Customer Banking Portal routes (Accounts, Transactions, Deposit, Withdraw, Transfer, Beneficiaries, Statement)."""
import csv
import io
from flask import Blueprint, Response, flash, g, redirect, render_template, request, url_for
from app.constants import ACTOR_CUSTOMER
from app.models.account import Account, Beneficiary
from app.models.transaction import Transaction
from app.services.authentication import require_portal
from app.services.banking_service import (
    add_beneficiary,
    execute_deposit,
    execute_fund_transfer,
    execute_withdrawal,
)
from app.utils import generate_code

banking_bp = Blueprint("banking", __name__, url_prefix="/banking")


@banking_bp.route("/accounts")
@require_portal(ACTOR_CUSTOMER, "view_own_account")
def accounts():
    cust = g.current_actor
    accts = Account.query.filter_by(customer_id=cust.id).all()
    return render_template("customer/accounts.html", customer=cust, accounts=accts)


@banking_bp.route("/transactions")
@require_portal(ACTOR_CUSTOMER, "view_own_account")
def transactions():
    cust = g.current_actor
    accts = Account.query.filter_by(customer_id=cust.id).all()
    acct_ids = [a.id for a in accts]
    txn_type = (request.args.get("txn_type") or "").strip().upper()
    q_text = (request.args.get("q") or "").strip()
    page = max(1, int(request.args.get("page", 1)))

    query = Transaction.query.filter(Transaction.account_id.in_(acct_ids)) if acct_ids else Transaction.query.filter(False)
    if txn_type in {"DEPOSIT", "WITHDRAWAL", "TRANSFER_OUT", "TRANSFER_IN"}:
        query = query.filter(Transaction.txn_type == txn_type)
    if q_text:
        like = f"%{q_text}%"
        query = query.filter((Transaction.description.ilike(like)) | (Transaction.txn_reference.ilike(like)))

    pagination = query.order_by(Transaction.created_at.desc()).paginate(page=page, per_page=15, error_out=False)
    return render_template(
        "customer/transactions.html",
        customer=cust,
        accounts=accts,
        pagination=pagination,
        txn_type=txn_type,
        q_text=q_text,
    )


@banking_bp.route("/deposit", methods=["POST"])
@require_portal(ACTOR_CUSTOMER, "transact_own_account")
def deposit():
    cust = g.current_actor
    try:
        txn = execute_deposit(
            customer=cust,
            account_id=int(request.form.get("account_id")),
            raw_amount=request.form.get("amount"),
            description=request.form.get("description", "Online Deposit"),
            idempotency_key=request.form.get("idempotency_key") or None,
        )
        flash(f"Deposit successful. Reference: {txn.txn_reference}", "success")
    except Exception as exc:
        flash(str(exc), "danger")
    return redirect(url_for("customer.dashboard"))


@banking_bp.route("/withdraw", methods=["POST"])
@require_portal(ACTOR_CUSTOMER, "transact_own_account")
def withdraw():
    cust = g.current_actor
    try:
        txn = execute_withdrawal(
            customer=cust,
            account_id=int(request.form.get("account_id")),
            raw_amount=request.form.get("amount"),
            description=request.form.get("description", "Online Withdrawal"),
            idempotency_key=request.form.get("idempotency_key") or None,
        )
        flash(f"Withdrawal completed. Reference: {txn.txn_reference}", "success")
    except Exception as exc:
        flash(str(exc), "danger")
    return redirect(url_for("customer.dashboard"))


@banking_bp.route("/transfer", methods=["GET", "POST"])
@require_portal(ACTOR_CUSTOMER, "transact_own_account")
def transfer():
    cust = g.current_actor
    accts = Account.query.filter_by(customer_id=cust.id, status="ACTIVE").all()
    beneficiaries = Beneficiary.query.filter_by(customer_id=cust.id).all()
    if request.method == "POST":
        try:
            txn = execute_fund_transfer(
                customer=cust,
                from_account_id=int(request.form.get("from_account_id")),
                to_account_number=request.form.get("to_account_number", ""),
                raw_amount=request.form.get("amount"),
                description=request.form.get("description", "Fund Transfer"),
                idempotency_key=request.form.get("idempotency_key") or None,
            )
            flash(f"Simulated transfer completed. Reference: {txn.txn_reference}", "success")
            return redirect(url_for("banking.transactions"))
        except Exception as exc:
            flash(str(exc), "danger")
    return render_template(
        "customer/transfer.html",
        customer=cust,
        accounts=accts,
        beneficiaries=beneficiaries,
        idem_key=generate_code("IDEM", 12),
    )


@banking_bp.route("/beneficiaries", methods=["GET", "POST"])
@require_portal(ACTOR_CUSTOMER, "view_own_account")
def beneficiaries():
    cust = g.current_actor
    if request.method == "POST":
        try:
            add_beneficiary(
                customer=cust,
                beneficiary_name=request.form.get("beneficiary_name", ""),
                account_number=request.form.get("account_number", ""),
                bank_name=request.form.get("bank_name", ""),
                ifsc_code=request.form.get("ifsc_code", ""),
                nickname=request.form.get("nickname", ""),
            )
            flash("Beneficiary added.", "success")
            return redirect(url_for("banking.beneficiaries"))
        except Exception as exc:
            flash(str(exc), "danger")
    items = Beneficiary.query.filter_by(customer_id=cust.id).order_by(Beneficiary.created_at.desc()).all()
    return render_template("customer/beneficiaries.html", customer=cust, beneficiaries=items)


@banking_bp.route("/statement")
@require_portal(ACTOR_CUSTOMER, "view_own_account")
def statement():
    cust = g.current_actor
    accts = Account.query.filter_by(customer_id=cust.id).all()
    acct_ids = [a.id for a in accts]
    txns = (
        Transaction.query.filter(Transaction.account_id.in_(acct_ids))
        .order_by(Transaction.created_at.desc())
        .all()
        if acct_ids else []
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["DataShield Synthetic Bank Statement", cust.full_name, cust.customer_code])
    writer.writerow(["Reference", "Date (UTC)", "Type", "Amount (INR)", "Balance After (INR)", "Counterparty", "Description"])
    for t in txns:
        writer.writerow([
            t.txn_reference,
            t.created_at.strftime("%Y-%m-%d %H:%M:%S"),
            t.txn_type,
            f"{t.amount:.2f}",
            f"{t.balance_after:.2f}",
            t.counterparty_account,
            t.description,
        ])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=statement_{cust.customer_code}.csv"},
    )
