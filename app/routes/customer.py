"""Customer Portal routes (Dashboard, Profile, Notifications, Support, My Documents)."""
from decimal import Decimal
from flask import Blueprint, flash, g, redirect, render_template, request, url_for
from app.constants import ACTOR_CUSTOMER, DOCUMENT_CATEGORIES
from app.extensions import db
from app.models.account import Account
from app.models.audit import Notification
from app.models.customer import SupportRequest
from app.models.document import Document
from app.models.transaction import Transaction
from app.services.authentication import require_portal
from app.services.banking_service import create_support_ticket
from app.utils import generate_code

customer_bp = Blueprint("customer", __name__, url_prefix="/customer")


@customer_bp.route("/dashboard")
@require_portal(ACTOR_CUSTOMER, "view_own_account")
def dashboard():
    cust = g.current_actor
    accts = Account.query.filter_by(customer_id=cust.id).all()
    primary = accts[0] if accts else None
    acct_ids = [a.id for a in accts]

    txns = (
        Transaction.query.filter(Transaction.account_id.in_(acct_ids))
        .order_by(Transaction.created_at.desc())
        .limit(8)
        .all()
        if acct_ids else []
    )

    all_txns = Transaction.query.filter(Transaction.account_id.in_(acct_ids)).all() if acct_ids else []
    total_deposits = sum((t.amount for t in all_txns if t.txn_type in {"DEPOSIT", "TRANSFER_IN"}), Decimal("0.00"))
    total_withdrawals = sum((t.amount for t in all_txns if t.txn_type in {"WITHDRAWAL", "TRANSFER_OUT"}), Decimal("0.00"))

    notifs = (
        Notification.query.filter_by(recipient_type=ACTOR_CUSTOMER, recipient_code=cust.customer_code)
        .order_by(Notification.created_at.desc())
        .limit(6)
        .all()
    )
    docs = (
        Document.query.filter_by(customer_id=cust.id)
        .order_by(Document.created_at.desc())
        .limit(5)
        .all()
    )
    tickets = (
        SupportRequest.query.filter_by(customer_id=cust.id)
        .order_by(SupportRequest.created_at.desc())
        .limit(5)
        .all()
    )

    return render_template(
        "customer/dashboard.html",
        customer=cust,
        accounts=accts,
        primary_account=primary,
        total_deposits=total_deposits,
        total_withdrawals=total_withdrawals,
        recent_transactions=txns,
        notifications=notifs,
        recent_documents=docs,
        recent_tickets=tickets,
        idem_deposit=generate_code("DEP", 10),
        idem_withdraw=generate_code("WDR", 10),
    )


@customer_bp.route("/documents")
@require_portal(ACTOR_CUSTOMER, "upload_documents")
def documents():
    cust = g.current_actor
    docs = (
        Document.query.filter_by(customer_id=cust.id)
        .order_by(Document.created_at.desc())
        .all()
    )
    return render_template(
        "customer/documents.html",
        customer=cust,
        documents=docs,
        categories=DOCUMENT_CATEGORIES,
    )


@customer_bp.route("/profile", methods=["GET", "POST"])
@require_portal(ACTOR_CUSTOMER, "view_own_account")
def profile():
    cust = g.current_actor
    if request.method == "POST":
        cust.full_name = (request.form.get("full_name") or cust.full_name).strip()
        cust.phone = (request.form.get("phone") or "").strip()
        cust.address = (request.form.get("address") or "").strip()
        db.session.commit()
        flash("Profile updated successfully.", "success")
        return redirect(url_for("customer.profile"))
    return render_template("customer/profile.html", customer=cust)


@customer_bp.route("/notifications", methods=["GET", "POST"])
@require_portal(ACTOR_CUSTOMER, "view_own_account")
def notifications():
    cust = g.current_actor
    if request.method == "POST":
        Notification.query.filter_by(
            recipient_type=ACTOR_CUSTOMER, recipient_code=cust.customer_code, is_read=False
        ).update({"is_read": True})
        db.session.commit()
        flash("All notifications marked as read.", "info")
        return redirect(url_for("customer.notifications"))
    items = (
        Notification.query.filter_by(recipient_type=ACTOR_CUSTOMER, recipient_code=cust.customer_code)
        .order_by(Notification.created_at.desc())
        .all()
    )
    return render_template("customer/notifications.html", customer=cust, notifications=items)


@customer_bp.route("/support", methods=["GET", "POST"])
@require_portal(ACTOR_CUSTOMER, "view_own_account")
def support():
    cust = g.current_actor
    if request.method == "POST":
        try:
            t = create_support_ticket(
                cust,
                request.form.get("subject", ""),
                request.form.get("category", "General Banking"),
                request.form.get("message", ""),
            )
            flash(f"Support request submitted. Ticket Reference: {t.ticket_code}", "success")
            return redirect(url_for("customer.support"))
        except Exception as exc:
            flash(str(exc), "danger")
    tickets = SupportRequest.query.filter_by(customer_id=cust.id).order_by(SupportRequest.created_at.desc()).all()
    return render_template("customer/support.html", customer=cust, tickets=tickets)
