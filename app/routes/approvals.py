"""Approval Workflow Routes for high-risk exports and supervised downloads."""
import os
from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, send_file, url_for
from app.constants import ACTOR_ADMIN, ACTOR_EMPLOYEE
from app.extensions import db
from app.models.audit import ApprovalRequest
from app.services.approval_workflow import process_approval_decision

approvals_bp = Blueprint("approvals", __name__, url_prefix="/approvals")


@approvals_bp.route("/")
def queue():
    if not g.current_actor or g.actor_type not in {ACTOR_ADMIN, ACTOR_EMPLOYEE}:
        abort(401)
    if "approve_exports" not in g.permissions:
        abort(403)
    items = ApprovalRequest.query.order_by(ApprovalRequest.created_at.desc()).all()
    return render_template("admin/approvals.html", approvals=items)


@approvals_bp.route("/<approval_code>/decide", methods=["POST"])
def decide(approval_code: str):
    if not g.current_actor or g.actor_type not in {ACTOR_ADMIN, ACTOR_EMPLOYEE}:
        abort(401)
    if "approve_exports" not in g.permissions:
        abort(403)

    req_obj = ApprovalRequest.query.filter_by(approval_code=approval_code).first_or_404()
    action = request.form.get("decision", "").upper()
    reason = request.form.get("reason", "")

    res = process_approval_decision(
        approval_req=req_obj,
        approver_code=g.actor_code,
        approver_role=g.actor_role,
        approve=(action == "APPROVE"),
        reason=reason,
    )
    db.session.commit()
    flash(res["message"], "success" if res["status"] == "APPROVED" else "warning")
    return redirect(request.referrer or url_for("approvals.queue"))


@approvals_bp.route("/<approval_code>/download")
def download_approved_export(approval_code: str):
    if not g.current_actor or g.actor_type not in {ACTOR_ADMIN, ACTOR_EMPLOYEE}:
        abort(401)
    req_obj = ApprovalRequest.query.filter_by(approval_code=approval_code).first_or_404()
    if req_obj.status != "APPROVED" or not req_obj.export_filename:
        abort(403)
    if g.actor_type == ACTOR_EMPLOYEE and req_obj.requester_code != g.actor_code and "approve_exports" not in g.permissions:
        abort(403)

    path = os.path.join(current_app.config["STORAGE_EXPORTS"], req_obj.export_filename)
    if not os.path.exists(path):
        abort(404)
    return send_file(path, as_attachment=True, download_name=req_obj.export_filename)
