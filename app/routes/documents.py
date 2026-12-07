"""
Document Upload, Automatic Scan Status, and Controlled Download Routes.
Enforces object-level authorization & Application Firewall before serving any file.
"""
import os
from flask import Blueprint, abort, current_app, flash, g, jsonify, redirect, request, send_file, url_for
from app.constants import ACTOR_ADMIN, ACTOR_CUSTOMER, ACTOR_EMPLOYEE, DECISION_BLOCK, DECISION_RESTRICT
from app.models.customer import Customer
from app.models.document import Document
from app.services.document_pipeline import ingest_and_scan_document
from app.services.security_agent import security_agent

documents_bp = Blueprint("documents", __name__, url_prefix="/documents")


@documents_bp.route("/upload", methods=["POST"])
def upload_document():
    if not g.current_actor or g.actor_type not in {ACTOR_CUSTOMER, ACTOR_EMPLOYEE}:
        abort(401)

    if "document_file" not in request.files:
        flash("Please choose a file to upload.", "danger")
        return redirect(request.referrer or url_for("public.home"))

    f = request.files["document_file"]
    if not f or not f.filename:
        flash("No file selected.", "danger")
        return redirect(request.referrer or url_for("public.home"))

    if g.actor_type == ACTOR_CUSTOMER:
        cust = g.current_actor
    else:
        if "view_customer_documents" not in g.permissions:
            abort(403)
        cid = request.form.get("customer_id")
        cust = Customer.query.get(int(cid)) if cid else None
        if not cust:
            flash("Please select a valid customer for this upload.", "danger")
            return redirect(url_for("employee.dashboard"))

    category = (request.form.get("category") or "Bank Statement").strip()
    description = (request.form.get("description") or "").strip()

    try:
        doc = ingest_and_scan_document(
            file_storage=f,
            original_filename=f.filename,
            mime_type=f.mimetype or "application/octet-stream",
            customer=cust,
            uploaded_by_type=g.actor_type,
            uploaded_by_code=g.actor_code,
            uploaded_by_role=g.actor_role,
            category=category,
            description=description,
            session_obj=g.db_session,
        )
        msg = (
            f"Document {doc.document_code} uploaded and automatically scanned. "
            f"Status: {doc.scan_status} | Security Decision: {doc.security_decision}."
        )
        cat_flash = "success" if doc.ai_eligible else ("warning" if doc.scan_status == "ALERT" else "danger")
        flash(msg, cat_flash)
        if request.headers.get("X-Requested-With") == "XMLHttpRequest":
            return jsonify({
                "ok": True,
                "document_code": doc.document_code,
                "scan_status": doc.scan_status,
                "security_decision": doc.security_decision,
                "ai_eligible": doc.ai_eligible,
            })
    except Exception as exc:
        if request.headers.get("X-Requested-With") == "XMLHttpRequest":
            return jsonify({"ok": False, "error": str(exc)}), 400
        flash(f"Upload failed: {exc}", "danger")

    if g.actor_type == ACTOR_CUSTOMER:
        return redirect(url_for("customer.documents"))
    return redirect(url_for("employee.dashboard"))


@documents_bp.route("/<doc_code>/status")
def document_status(doc_code: str):
    if not g.current_actor:
        abort(401)
    doc = Document.query.filter_by(document_code=doc_code).first_or_404()
    if g.actor_type == ACTOR_CUSTOMER and doc.customer_id != g.current_actor.id:
        abort(403)
    return jsonify({
        "document_code": doc.document_code,
        "scan_status": doc.scan_status,
        "security_decision": doc.security_decision,
        "processing_status": doc.processing_status,
        "ai_eligible": doc.ai_eligible,
        "sensitivity_level": doc.sensitivity_level,
    })


@documents_bp.route("/<doc_code>/download")
def download_document(doc_code: str):
    if not g.current_actor:
        abort(401)
    doc = Document.query.filter_by(document_code=doc_code).first_or_404()

    # Object-level ownership & firewall validation
    cross_cust = (g.actor_type == ACTOR_CUSTOMER and doc.customer_id != g.current_actor.id)
    req_perm = "upload_documents" if g.actor_type == ACTOR_CUSTOMER else "view_customer_documents"

    ev = security_agent.evaluate_request(
        actor_type=g.actor_type,
        actor_code=g.actor_code,
        actor_role=g.actor_role,
        user_permissions=g.permissions,
        required_permission=req_perm,
        session_obj=g.db_session,
        endpoint=f"/documents/{doc_code}/download",
        method="GET",
        resource_id=doc.resource_id,
        resource_type="DOCUMENT",
        resource_ref=doc.document_code,
        resource_sensitivity=doc.sensitivity_level,
        operation="DOWNLOAD",
        destination="CUSTOMER_DOWNLOAD_PORTAL" if g.actor_type == ACTOR_CUSTOMER else "INTERNAL_PORTAL",
        record_count=1,
        cross_customer_violation=cross_cust,
        document_id=doc.id,
        document_scan_status=doc.scan_status,
    )

    if cross_cust:
        abort(403)

    if ev["decision"] in {DECISION_BLOCK, DECISION_RESTRICT} or doc.scan_status in {"BLOCKED", "FAILED"}:
        flash(f"Download blocked by DataShield Security Policy ({ev['decision']}).", "danger")
        abort(403)

    base_dir = {
        "originals": current_app.config["STORAGE_ORIGINALS"],
        "quarantine": current_app.config["STORAGE_QUARANTINE"],
        "processed": current_app.config["STORAGE_PROCESSED"],
    }.get(doc.storage_area, current_app.config["STORAGE_ORIGINALS"])
    path = os.path.join(base_dir, doc.stored_filename)
    if not os.path.exists(path):
        abort(404)

    return send_file(path, as_attachment=True, download_name=doc.original_filename)
