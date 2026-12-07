"""Document and DocumentExtraction database models."""
from app.extensions import db
from app.utils import utcnow


class Document(db.Model):
    __tablename__ = "documents"

    id = db.Column(db.Integer, primary_key=True)
    document_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    customer_id = db.Column(db.Integer, db.ForeignKey("customers.id", ondelete="CASCADE"), nullable=False, index=True)
    uploaded_by_type = db.Column(db.String(20), nullable=False)  # CUSTOMER, EMPLOYEE
    uploaded_by_code = db.Column(db.String(40), nullable=False)
    category = db.Column(db.String(80), nullable=False)
    description = db.Column(db.String(500), nullable=False, default="")
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), unique=True, nullable=False)
    storage_area = db.Column(db.String(30), nullable=False, default="originals")  # originals, quarantine, processed
    mime_type = db.Column(db.String(100), nullable=False)
    file_extension = db.Column(db.String(20), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    file_hash = db.Column(db.String(64), nullable=False, index=True)
    sensitivity_level = db.Column(db.String(30), nullable=False, default="CONFIDENTIAL", index=True)
    scan_status = db.Column(db.String(30), nullable=False, default="UPLOADED", index=True)
    security_decision = db.Column(db.String(30), nullable=False, default="PENDING", index=True)
    processing_status = db.Column(db.String(40), nullable=False, default="QUEUED")
    ai_eligible = db.Column(db.Boolean, nullable=False, default=False)
    assigned_employee_id = db.Column(db.Integer, db.ForeignKey("employees.id", ondelete="SET NULL"), nullable=True, index=True)
    resource_id = db.Column(db.Integer, db.ForeignKey("resources.id", ondelete="SET NULL"), nullable=True)
    version = db.Column(db.Integer, nullable=False, default=1)
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    customer = db.relationship("Customer", back_populates="documents")
    assigned_employee = db.relationship("Employee", lazy="joined")
    extractions = db.relationship("DocumentExtraction", back_populates="document", cascade="all, delete-orphan")
    scans = db.relationship("SecurityScan", back_populates="document", order_by="desc(SecurityScan.started_at)", cascade="all, delete-orphan")


class DocumentExtraction(db.Model):
    __tablename__ = "document_extractions"

    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(db.Integer, db.ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True)
    extraction_status = db.Column(db.String(30), nullable=False)  # SUCCESS, PARTIAL, FAILED
    page_or_sheet_count = db.Column(db.Integer, nullable=False, default=0)
    extracted_text = db.Column(db.Text, nullable=False, default="")
    normalized_text = db.Column(db.Text, nullable=False, default="")
    segments_json = db.Column(db.Text, nullable=False, default="[]")
    metadata_json = db.Column(db.Text, nullable=False, default="{}")
    hidden_indicators_json = db.Column(db.Text, nullable=False, default="[]")
    limitations_note = db.Column(db.String(500), nullable=False, default="")
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    document = db.relationship("Document", back_populates="extractions")
