"""Banking Transaction model (strictly separated from security audit logs)."""
from app.extensions import db
from app.utils import utcnow


class Transaction(db.Model):
    __tablename__ = "transactions"

    id = db.Column(db.Integer, primary_key=True)
    txn_reference = db.Column(db.String(40), unique=True, nullable=False, index=True)
    account_id = db.Column(db.Integer, db.ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False, index=True)
    txn_type = db.Column(db.String(20), nullable=False, index=True)  # DEPOSIT, WITHDRAWAL, TRANSFER_OUT, TRANSFER_IN
    amount = db.Column(db.Numeric(14, 2), nullable=False)
    balance_after = db.Column(db.Numeric(14, 2), nullable=False)
    counterparty_account = db.Column(db.String(32), nullable=False, default="")
    counterparty_name = db.Column(db.String(120), nullable=False, default="")
    description = db.Column(db.String(255), nullable=False, default="")
    idempotency_key = db.Column(db.String(80), unique=True, nullable=True)
    status = db.Column(db.String(20), nullable=False, default="COMPLETED")
    is_synthetic = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)

    account = db.relationship("Account", back_populates="transactions")
