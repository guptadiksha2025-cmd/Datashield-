"""Customer and SupportRequest database models."""
from app.extensions import db
from app.utils import utcnow


class Customer(db.Model):
    __tablename__ = "customers"

    id = db.Column(db.Integer, primary_key=True)
    customer_code = db.Column(db.String(32), unique=True, nullable=False, index=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    phone = db.Column(db.String(30), nullable=False, default="")
    address = db.Column(db.String(255), nullable=False, default="")
    bank_name = db.Column(db.String(100), nullable=False, default="DataShield Bank")
    account_year = db.Column(db.Integer, nullable=False, default=2026)
    department = db.Column(db.String(80), nullable=False, default="Accounts", index=True)
    assigned_employee_id = db.Column(db.Integer, db.ForeignKey("employees.id", ondelete="SET NULL"), nullable=True, index=True)
    pan_masked = db.Column(db.String(20), nullable=False, default="")
    kyc_status = db.Column(db.String(30), nullable=False, default="VERIFIED")
    role_id = db.Column(db.Integer, db.ForeignKey("roles.id"), nullable=False)
    account_status = db.Column(db.String(20), nullable=False, default="ACTIVE", index=True)
    failed_login_count = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    reset_token = db.Column(db.String(120), nullable=True)
    reset_token_expires = db.Column(db.DateTime, nullable=True)
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    role = db.relationship("Role", lazy="joined")
    assigned_employee = db.relationship("Employee", foreign_keys=[assigned_employee_id], lazy="joined")
    accounts = db.relationship("Account", back_populates="customer", lazy="select", cascade="all, delete-orphan")
    beneficiaries = db.relationship("Beneficiary", back_populates="customer", lazy="select", cascade="all, delete-orphan")
    documents = db.relationship("Document", back_populates="customer", lazy="select", cascade="all, delete-orphan")
    support_requests = db.relationship("SupportRequest", back_populates="customer", lazy="select", cascade="all, delete-orphan")


class SupportRequest(db.Model):
    __tablename__ = "support_requests"

    id = db.Column(db.Integer, primary_key=True)
    ticket_code = db.Column(db.String(32), unique=True, nullable=False, index=True)
    customer_id = db.Column(db.Integer, db.ForeignKey("customers.id", ondelete="CASCADE"), nullable=False, index=True)
    subject = db.Column(db.String(150), nullable=False)
    category = db.Column(db.String(60), nullable=False)
    message = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(30), nullable=False, default="OPEN")
    resolution_notes = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    customer = db.relationship("Customer", back_populates="support_requests")
