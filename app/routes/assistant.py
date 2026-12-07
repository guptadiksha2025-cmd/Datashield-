"""AI Banking Assistant Routes routed exclusively through the AI Security Gateway."""
from flask import Blueprint, flash, g, jsonify, redirect, request, url_for
from app.constants import ACTOR_EMPLOYEE
from app.models.document import Document
from app.services.ai_gateway import process_ai_assistant_query
from app.services.authentication import require_portal
from app.services.security_agent import security_agent

assistant_bp = Blueprint("assistant", __name__, url_prefix="/assistant")


@assistant_bp.route("/query", methods=["POST"])
@require_portal(ACTOR_EMPLOYEE, "use_ai_assistant")
def query_assistant():
    emp = g.current_actor
    if request.is_json:
        payload = request.get_json(silent=True) or {}
        doc_code = payload.get("document_code", "")
        question = payload.get("question", "")
    else:
        doc_code = request.form.get("document_code", "")
        question = request.form.get("question", "")

    doc = Document.query.filter_by(document_code=doc_code).first_or_404()
    if not question.strip():
        if request.is_json:
            return jsonify({"ok": False, "error": "Question cannot be empty."}), 400
        flash("Please enter a question for the AI assistant.", "warning")
        return redirect(url_for("employee.document_detail", doc_code=doc_code))

    res = process_ai_assistant_query(
        security_agent=security_agent,
        employee=emp,
        document=doc,
        question=question.strip(),
        session_obj=g.db_session,
    )

    if request.is_json:
        return jsonify({"ok": res["permitted"], **res})

    flash(
        "AI Assistant responded via Security Gateway." if res["permitted"] else f"Gateway Blocked: {res['answer']}",
        "success" if res["permitted"] else "danger",
    )
    return redirect(url_for("employee.document_detail", doc_code=doc_code))
