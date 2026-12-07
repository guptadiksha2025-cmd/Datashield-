"""Account and Beneficiary banking models."""
from app.extensions import db
from app.utils import utcnow


class Account(db.Model):
    __tablename__ = "accounts"

    id = db.Column(db.Integer, primary_key=True)
    account_number = db.Column(db.String(24), unique=True, nullable=False, index=True)
    account_number_masked = db.Column(db.String(24), nullable=False)
    customer_id = db.Column(db.Integer, db.ForeignKey("customers.id", ondelete="CASCADE"), nullable=False, index=True)
    account_type = db.Column(db.String(20), nullable=False, default="SAVINGS")  # SAVINGS, CURRENT
    balance = db.Column(db.Numeric(14, 2), nullable=False, default=0)
    currency = db.Column(db.String(8), nullable=False, default="INR")
    ifsc_code = db.Column(db.String(20), nullable=False, default="DSBK0001042")
    branch_name = db.Column(db.String(80), nullable=False, default="Fort Financial Center")
    status = db.Column(db.String(20), nullable=False, default="ACTIVE")
    is_synthetic = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    customer = db.relationship("Customer", back_populates="accounts")
    transactions = db.relationship(
        "Transaction",
        back_populates="account",
        order_by="desc(Transaction.created_at)",
        lazy="select",
        cascade="all, delete-orphan",
    )


class Beneficiary(db.Model):
    __tablename__ = "beneficiaries"

    id = db.Column(db.Integer, primary_key=True)
    customer_id = db.Column(db.Integer, db.ForeignKey("customers.id", ondelete="CASCADE"), nullable=False, index=True)
    beneficiary_name = db.Column(db.String(120), nullable=False)
    account_number = db.Column(db.String(24), nullable=False)
    bank_name = db.Column(db.String(100), nullable=False)
    ifsc_code = db.Column(db.String(20), nullable=False)
    nickname = db.Column(db.String(60), nullable=False, default="")
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    customer = db.relationship("Customer", back_populates="beneficiaries")

    __table_args__ = (
        db.UniqueConstraint("customer_id", "account_number", name="uq_customer_beneficiary_acct"),
    )
