"""
Honeytoken DLP, Domain Workspace, Profile Datasets, Approval-Gated Documents,
120-Signature Prompt Scanner, and Line-Level Classifier Routes.
"""
import csv
import hmac
import io
import json
import random
import re
import secrets
import time
from functools import wraps
from pathlib import Path
from flask import Blueprint, Response, current_app, g, jsonify, redirect, render_template, request, session, url_for
from app.constants import ACTOR_ADMIN, ACTOR_EMPLOYEE
from app.extensions import csrf, db
from app.models.employee import Employee
from app.models.security import HoneyToken
from app.services.alert_service import create_unified_alert
from app.services.authentication import authenticate_actor, bind_flask_session, logout_current_actor, register_employee_request
from app.services.honeytoken_dlp import (
    QUESTIONS,
    account_remaining,
    build_hidden_decoy_sample,
    domain_document_catalog,
    domain_files,
    embed_honeytoken,
    is_current_actor_dlp_locked,
    issue_domain_lock,
    legacy_financial_path,
    load_doc_requests,
    load_honeytokens,
    load_user_datasets,
    log_dlp_event,
    make_honeytoken,
    read_csv_rows,
    register_dataset_honeytoken,
    release_incident_lock,
    remove_honeytoken_from_content,
    save_doc_requests,
    save_user_datasets,
    trigger_honeytoken_lock,
    write_csv_rows,
)
from app.services.line_classifier import (
    DOCUMENT_EXTENSIONS,
    MAX_LINE_SCAN_BYTES,
    THREAT_SIGNATURES,
    classify_lines,
    detect_prompt_lines,
    extract_memory_document,
)

dlp_bp = Blueprint("dlp", __name__)


def _user_dict() -> dict | None:
    actor = getattr(g, "current_actor", None)
    if not actor or g.actor_type not in {ACTOR_ADMIN, ACTOR_EMPLOYEE}:
        return None
    return {
        "name": actor.full_name,
        "email": actor.email,
        "role": "admin" if g.actor_type == ACTOR_ADMIN else "employee",
        "actor_role": g.actor_role,
        "employee_id": getattr(actor, "employee_code", getattr(actor, "admin_code", "")),
        "department": getattr(actor, "department", "Security Administration"),
    }


def _domain_for_user() -> str:
    actor = getattr(g, "current_actor", None)
    return getattr(actor, "department", "") or session.get("department", "")


def _dlp_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not getattr(g, "current_actor", None) or g.actor_type not in {ACTOR_ADMIN, ACTOR_EMPLOYEE}:
            return jsonify(ok=False, error="Authentication required."), 401
        if g.actor_type != ACTOR_ADMIN and is_current_actor_dlp_locked():
            return jsonify(
                ok=False,
                locked=True,
                remaining=account_remaining(g.current_actor.email),
                incident_code=session.get("incident_code"),
            ), 423
        return fn(*args, **kwargs)
    return wrapper


def _dlp_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not getattr(g, "current_actor", None) or g.actor_type != ACTOR_ADMIN:
            return jsonify(ok=False, error="Administrator privileges required."), 403
        return fn(*args, **kwargs)
    return wrapper


# --- Unified Login Alias & JSON Auth APIs (Honeytokens-Compatible) ---

@dlp_bp.get("/login")
def login_redirect():
    return redirect(url_for("auth.unified_login"))


@dlp_bp.post("/api/login")
@csrf.exempt
def api_login():
    d = request.get_json(silent=True) or {}
    email = (d.get("email") or "").strip().lower()
    pw = d.get("password") or ""
    allowed_domain = current_app.config.get("ALLOWED_EMAIL_DOMAIN", "@tueh.com")
    if not email.endswith(allowed_domain):
        return jsonify(ok=False, error=f"Only {allowed_domain} accounts are allowed."), 403

    portal = ACTOR_ADMIN if email == "admin@tueh.com" else ACTOR_EMPLOYEE
    res = authenticate_actor(portal_type=portal, username_or_email=email, password=pw)
    if not res["ok"]:
        status = 423 if res.get("locked") else (403 if "dataset" in res["error"] or "approval" in res["error"] or "suspended" in res["error"] else 401)
        return jsonify(
            ok=False,
            error=res["error"],
            locked=bool(res.get("locked")),
            remaining=res.get("remaining", 0),
        ), status

    bind_flask_session(res)
    if portal == ACTOR_ADMIN:
        log_dlp_event("ADMIN_LOGIN", "Admin signed in.", actor_email=email)
        db.session.commit()
        return jsonify(ok=True, redirect=url_for("admin.dashboard"))
    log_dlp_event("EMPLOYEE_LOGIN", "Employee signed in.", actor_email=email)
    db.session.commit()
    return jsonify(ok=True, redirect=url_for("dlp.access_gate"))


@dlp_bp.post("/api/register")
@csrf.exempt
def api_register():
    d = request.get_json(silent=True) or {}
    try:
        emp = register_employee_request(
            full_name=str(d.get("name", "")),
            email=str(d.get("email", "")),
            password=str(d.get("password", "")),
            department=str(d.get("department", "")),
        )
        return jsonify(
            ok=True,
            employee_code=emp.employee_code,
            message="Registration submitted. An administrator must approve the account before login.",
        )
    except ValueError as exc:
        msg = str(exc)
        status = 409 if "already registered" in msg else 400
        return jsonify(ok=False, error=msg), status


@dlp_bp.post("/api/logout")
@csrf.exempt
def api_logout():
    logout_current_actor()
    return jsonify(ok=True)


@dlp_bp.get("/api/status")
def api_status():
    user = _user_dict()
    is_admin = bool(user and user["role"] == "admin")
    rem = 0 if (not user or is_admin) else account_remaining(user["email"])
    return jsonify(
        authenticated=bool(user),
        user=user,
        locked=rem > 0,
        remaining=max(0, rem),
        incident_code=session.get("incident_code"),
        data_unlocked=bool(session.get("data_unlocked")),
    )


# --- Secondary Security Question Gate (/access) ---

@dlp_bp.get("/access")
def access_gate():
    if not getattr(g, "current_actor", None):
        return redirect(url_for("auth.unified_login"))
    if g.actor_type == ACTOR_ADMIN:
        return redirect(url_for("admin.dashboard"))
    return render_template(
        "dlp/access.html",
        dlp_locked=is_current_actor_dlp_locked(),
        dlp_remaining=account_remaining(g.current_actor.email),
        incident_code=session.get("incident_code"),
    )


@dlp_bp.get("/api/security-question")
@_dlp_auth
def security_question():
    if "access_question" not in session:
        session["access_question"] = random.choice(QUESTIONS)
    return jsonify(ok=True, question=session["access_question"]["q"])


@dlp_bp.post("/api/verify-access")
@_dlp_auth
def verify_access():
    q = session.get("access_question") or random.choice(QUESTIONS)
    session["access_question"] = q
    ans = (request.get_json(silent=True) or {}).get("answer", "").strip().lower()
    if ans == q["a"]:
        session["data_unlocked"] = True
        session.pop("access_question", None)
        return jsonify(ok=True, redirect=url_for("employee.dashboard"))
    choices = [x for x in QUESTIONS if x["q"] != q["q"]]
    session["access_question"] = random.choice(choices)
    return jsonify(ok=False, error="Incorrect answer.", question=session["access_question"]["q"]), 403


# --- Domain-Controlled Workspace & Honeytoken Selection/Edit Detection ---

@dlp_bp.get("/employee/domain-workspace")
@dlp_bp.get("/dashboard")
def domain_workspace():
    if not getattr(g, "current_actor", None):
        return redirect(url_for("auth.unified_login"))
    if g.actor_type == ACTOR_EMPLOYEE and not session.get("data_unlocked"):
        return redirect(url_for("dlp.access_gate"))
    return render_template("dlp/domain_workspace.html")


@dlp_bp.get("/api/domain-datasets")
@_dlp_auth
def api_domain_datasets():
    return jsonify(
        ok=True,
        domains=list(domain_files().keys()),
        user_domain=_domain_for_user(),
    )


def _check_selected_honeytoken(payload: dict, source_label: str):
    if g.actor_type == ACTOR_ADMIN:
        return jsonify(ok=True, triggered=False, admin_exempt=True)
    selected = str(payload.get("selected_text") or payload.get("value") or "")
    normalized = " ".join(selected.replace("\u00a0", " ").split()).casefold()
    if not normalized:
        return jsonify(ok=True, triggered=False)

    tokens = load_honeytokens().get("tokens", [])
    matched = next(
        (
            str(tok)
            for tok in tokens
            if str(tok).strip() and " ".join(str(tok).replace("\u00a0", " ").split()).casefold() in normalized
        ),
        None,
    )
    lock_any = bool(payload.get("lock_on_selection") or payload.get("copy_attempt"))
    if not matched and not lock_any:
        return jsonify(ok=True, triggered=False)

    if not matched and len(normalized) < 2 and not payload.get("copy_attempt"):
        return jsonify(ok=True, triggered=False)

    ds_label = str(payload.get("domain") or payload.get("dataset") or payload.get("page") or "protected data")[:80]
    event_kind = "HONEYTOKEN_TRIGGERED" if matched else "DLP_SELECTION_COPY_LOCK"
    detail = (
        f"Honeytoken detected in browser text selection ({source_label}; dataset={ds_label})."
        if matched
        else f"Mouse text-selection / copy attempt on protected data ({source_label}; location={ds_label})."
    )
    code, remaining = trigger_honeytoken_lock(
        g.current_actor.email,
        detail,
        decoy_token=matched,
        event_kind=event_kind,
    )
    return jsonify(
        ok=False,
        triggered=True,
        locked=True,
        remaining=remaining,
        incident_code=code,
        error="DLP violation: selecting or copying protected data is blocked. Account locked for 5 minutes.",
    ), 423


@dlp_bp.post("/api/dlp/selection-lock")
@_dlp_auth
def dlp_selection_lock():
    """Global endpoint triggered when an employee highlights or attempts to copy protected data."""
    payload = request.get_json(silent=True) or {}
    payload["lock_on_selection"] = True
    return _check_selected_honeytoken(payload, str(payload.get("source") or "mouse selection / copy attempt"))


@dlp_bp.post("/api/check-selection")
@_dlp_auth
def check_selection():
    payload = request.get_json(silent=True) or {}
    return _check_selected_honeytoken(payload, str(payload.get("source") or "browser selection"))


@dlp_bp.post("/api/protected")
@_dlp_auth
def protected_compat():
    payload = request.get_json(silent=True) or {}
    return _check_selected_honeytoken(payload, "legacy protected selection")


@dlp_bp.post("/api/check-domain-selection")
@_dlp_auth
def check_domain_selection():
    payload = request.get_json(silent=True) or {}
    domain = str(payload.get("domain") or "")
    if domain and domain != _domain_for_user() and g.actor_type != ACTOR_ADMIN:
        return jsonify(ok=False, error="Selection check is outside the employee assigned domain."), 403
    return _check_selected_honeytoken(payload, str(payload.get("source") or "domain dataset selection"))


@dlp_bp.post("/api/honeytoken-edit")
@_dlp_auth
def honeytoken_edit():
    if g.actor_type == ACTOR_ADMIN:
        return jsonify(ok=True, triggered=False, admin_exempt=True)

    payload = request.get_json(silent=True) or {}
    token = str(payload.get("token") or "").strip()
    dataset = str(payload.get("dataset") or "").strip()
    field = str(payload.get("field") or "").strip()
    tokens = load_honeytokens().get("tokens", [])
    dfiles = domain_files()
    valid = False

    if field == "personal dataset admin review control":
        own = load_user_datasets(g.current_actor.email)
        valid = any(d.get("name") == dataset and hmac.compare_digest(str(d.get("honeytoken", "")), token) for d in own)
    elif dataset == _domain_for_user() and dataset in dfiles and field in ("Admin_Review_Control", "Reference_Code", "Honeytoken"):
        if field == "Admin_Review_Control":
            valid = token in [t for t in tokens if str(t).startswith("REF-")]
        else:
            valid = any(str(row.get(field, "")) == token for row in read_csv_rows(dfiles[dataset]))

    if not token or token not in tokens or not valid:
        return jsonify(ok=False, error="The protected control could not be verified for this account and dataset."), 400

    code, remaining = trigger_honeytoken_lock(
        g.current_actor.email,
        f"Honeytoken edit attempt in {dataset[:100]} ({field[:100]})",
        decoy_token=token,
    )
    return jsonify(
        ok=False,
        triggered=True,
        locked=True,
        remaining=remaining,
        incident_code=code,
        error="Protected admin-only control edit detected. Access is locked for 5 minutes.",
    ), 423


@dlp_bp.get("/api/domain-dataset/<path:domain>")
@_dlp_auth
def api_domain_dataset_get(domain: str):
    dfiles = domain_files()
    if domain not in dfiles:
        return jsonify(ok=False, error="Unknown dataset."), 404
    user_domain = _domain_for_user()
    if g.actor_type != ACTOR_ADMIN and domain != user_domain:
        code, rem = issue_domain_lock(g.current_actor.email, domain)
        return jsonify(
            ok=False,
            unauthorized=True,
            locked=True,
            remaining=rem,
            admin_alert=True,
            error="Unauthorized dataset access. Security incident sent to administrator.",
            incident_id=code,
        ), 423

    rows = read_csv_rows(dfiles[domain])
    tokens = [t for t in load_honeytokens().get("tokens", []) if str(t).startswith("REF-")]
    if tokens:
        for i, row in enumerate(rows):
            row["Admin_Review_Control"] = tokens[i % len(tokens)]
    columns = list(rows[0]) if rows else []
    if tokens and "Admin_Review_Control" not in columns:
        columns.append("Admin_Review_Control")
    return jsonify(
        ok=True,
        domain=domain,
        columns=columns,
        rows=rows,
        editable=(g.actor_type == ACTOR_ADMIN or domain == user_domain),
    )


@dlp_bp.post("/api/domain-dataset/<path:domain>")
@_dlp_auth
def api_domain_dataset_save(domain: str):
    dfiles = domain_files()
    if domain not in dfiles:
        return jsonify(ok=False, error="Unknown dataset."), 404
    user_domain = _domain_for_user()
    if g.actor_type != ACTOR_ADMIN and domain != user_domain:
        code, rem = issue_domain_lock(g.current_actor.email, domain)
        return jsonify(
            ok=False,
            unauthorized=True,
            locked=True,
            remaining=rem,
            admin_alert=True,
            error="Unauthorized dataset edit. Security incident sent to administrator.",
            incident_id=code,
        ), 423

    rows = (request.get_json(silent=True) or {}).get("rows", [])
    if not rows:
        return jsonify(ok=False, error="Dataset cannot be empty."), 400
    clean_rows = [{k: v for k, v in row.items() if k != "Admin_Review_Control"} for row in rows if isinstance(row, dict)]
    if not clean_rows:
        return jsonify(ok=False, error="Dataset cannot be empty."), 400
    write_csv_rows(dfiles[domain], clean_rows, list(clean_rows[0]))
    log_dlp_event("DOMAIN_DATASET_UPDATED", f"{domain} dataset edited by {g.current_actor.email}.")
    db.session.commit()
    return jsonify(ok=True)


# --- Employee Profile & Personal Datasets ---

@dlp_bp.get("/employee/profile")
@dlp_bp.get("/profile")
def profile_page():
    if not getattr(g, "current_actor", None):
        return redirect(url_for("auth.unified_login"))
    if g.actor_type == ACTOR_ADMIN:
        return redirect(url_for("dlp.admin_honeytokens_page"))
    if g.actor_type == ACTOR_EMPLOYEE and not session.get("data_unlocked"):
        return redirect(url_for("dlp.access_gate"))
    return render_template("dlp/profile.html")


@dlp_bp.get("/api/profile/datasets")
@_dlp_auth
def profile_datasets_list():
    if g.actor_type == ACTOR_ADMIN:
        return jsonify(ok=False, error="Employee profile datasets are not used by administrator accounts."), 400
    datasets = load_user_datasets(g.current_actor.email)
    return jsonify(
        ok=True,
        datasets=[
            {
                "id": d["id"],
                "name": d["name"],
                "created_at": d["created_at"],
                "updated_at": d["updated_at"],
                "content": remove_honeytoken_from_content(d.get("content", ""), d.get("honeytoken", "")),
            }
            for d in datasets
        ],
    )


@dlp_bp.post("/api/profile/datasets")
@_dlp_auth
def profile_dataset_save():
    if g.actor_type == ACTOR_ADMIN:
        return jsonify(ok=False, error="Administrator accounts do not use employee profile datasets."), 400
    payload = request.get_json(silent=True) or {}
    name = " ".join(str(payload.get("name") or "").split())[:100]
    content = str(payload.get("content") or "")
    dataset_id = str(payload.get("id") or "").strip()
    if not name:
        return jsonify(ok=False, error="Enter a dataset name."), 400
    if not content.strip():
        return jsonify(ok=False, error="Enter dataset text or paste CSV content."), 400
    if len(content) > 100000:
        return jsonify(ok=False, error="Dataset content exceeds 100,000 characters."), 413

    items = load_user_datasets(g.current_actor.email)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    existing = next((d for d in items if d.get("id") == dataset_id), None) if dataset_id else None
    if existing:
        token = existing.get("honeytoken") or make_honeytoken(content)
        if token and token in content:
            code, remaining = trigger_honeytoken_lock(
                g.current_actor.email,
                f"Honeytoken tampering attempt in employee dataset '{name[:80]}'",
                decoy_token=token,
            )
            return jsonify(
                ok=False,
                locked=True,
                incident_id=code,
                incident_code=code,
                remaining=remaining,
                error="A hidden security canary was submitted as editable content. Your account is temporarily locked.",
            ), 423
        saved = existing
        saved.update({"name": name, "updated_at": now, "honeytoken": token, "content": content})
    else:
        token = make_honeytoken(content)
        saved = {
            "id": "UDS-" + secrets.token_hex(5).upper(),
            "name": name,
            "honeytoken": token,
            "created_at": now,
            "updated_at": now,
            "content": content,
        }
        items.append(saved)

    safe_content, location = embed_honeytoken(content, token)
    saved["content"] = safe_content
    saved["decoy_sample"] = build_hidden_decoy_sample(content, token)
    save_user_datasets(g.current_actor.email, items)
    register_dataset_honeytoken(
        token=token,
        dataset_id=saved["id"],
        dataset_name=name,
        owner_email=g.current_actor.email,
        location=location,
    )
    log_dlp_event("EMPLOYEE_DATASET_SAVED", f"Employee saved personal dataset '{name}' (content omitted from audit log).")
    db.session.commit()
    return jsonify(
        ok=True,
        dataset={"id": saved["id"], "name": saved["name"], "created_at": saved["created_at"], "updated_at": saved["updated_at"]},
        message="Dataset saved and remains editable. A data-derived hidden decoy sample was registered for the administrator.",
    )


@dlp_bp.post("/api/profile/save-domain-dataset")
@_dlp_auth
def profile_save_domain_dataset():
    if g.actor_type == ACTOR_ADMIN:
        return jsonify(ok=False, error="Administrator accounts use the administrator workspace."), 400
    domain = _domain_for_user()
    dfiles = domain_files()
    if domain not in dfiles:
        return jsonify(ok=False, error="Your account is not assigned to a supported domain dataset."), 400
    rows = read_csv_rows(dfiles[domain])
    if not rows:
        return jsonify(ok=False, error="The domain dataset is empty."), 400

    buf = io.StringIO(newline="")
    fields = list(rows[0].keys())
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    content = buf.getvalue()

    items = load_user_datasets(g.current_actor.email)
    name = f"{domain} Domain Dataset"
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    existing = next((d for d in items if d.get("name") == name), None)
    if existing:
        token = existing.get("honeytoken") or make_honeytoken(content)
        saved = existing
        saved.update({"updated_at": now, "honeytoken": token})
    else:
        token = make_honeytoken(content)
        saved = {
            "id": "UDS-" + secrets.token_hex(5).upper(),
            "name": name,
            "content": "",
            "honeytoken": token,
            "created_at": now,
            "updated_at": now,
        }
        items.append(saved)

    saved["content"], location = embed_honeytoken(content, token)
    saved["decoy_sample"] = build_hidden_decoy_sample(content, token)
    save_user_datasets(g.current_actor.email, items)
    register_dataset_honeytoken(
        token=token,
        dataset_id=saved["id"],
        dataset_name=name,
        owner_email=g.current_actor.email,
        location=location,
    )
    log_dlp_event("DOMAIN_DATASET_COPIED_TO_PROFILE", f"Employee saved a private copy of the {domain} domain dataset.")
    db.session.commit()
    return jsonify(
        ok=True,
        dataset={"id": saved["id"], "name": saved["name"], "created_at": saved["created_at"], "updated_at": saved["updated_at"]},
        message=f"{domain} dataset saved to your profile. Its hidden, data-derived decoy sample was registered for the administrator.",
    )


@dlp_bp.get("/api/profile/datasets/template.xlsx")
@_dlp_auth
def profile_dataset_excel_template():
    if g.actor_type == ACTOR_ADMIN:
        return jsonify(ok=False, error="Use the administrator workspace for admin datasets."), 400
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill

    wb = Workbook()
    ws = wb.active
    ws.title = "Dataset"
    ws.append(["Record_ID", "Description", "Amount", "Notes"])
    ws.append(["EXAMPLE-001", "Replace this example row", "125.50", "Ordinary review note"])
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="245A81")
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    for col, width in {"A": 18, "B": 34, "C": 16, "D": 50}.items():
        ws.column_dimensions[col].width = width
    out = io.BytesIO()
    wb.save(out)
    wb.close()
    out.seek(0)
    return Response(
        out.getvalue(),
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="datashield_dataset_template.xlsx"', "Cache-Control": "no-store"},
    )


@dlp_bp.post("/api/profile/datasets/import-excel")
@_dlp_auth
def profile_dataset_import_excel():
    if g.actor_type == ACTOR_ADMIN:
        return jsonify(ok=False, error="Use the administrator workspace for admin datasets."), 400
    uploaded = request.files.get("file")
    name = " ".join(str(request.form.get("name") or "").split())[:100]
    if not uploaded or not uploaded.filename:
        return jsonify(ok=False, error="Choose an .xlsx Excel file."), 400
    if Path(uploaded.filename).suffix.lower() != ".xlsx":
        return jsonify(ok=False, error="Only .xlsx Excel files are supported for dataset creation."), 400
    raw = uploaded.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        return jsonify(ok=False, error="Excel file must be 2 MB or smaller."), 413
    if not raw:
        return jsonify(ok=False, error="The Excel file is empty."), 400

    try:
        from openpyxl import load_workbook
        wb = load_workbook(io.BytesIO(raw), read_only=True, data_only=False)
        ws = wb.active
        rows = []
        for row in ws.iter_rows(values_only=True):
            vals = ["" if value is None else str(value) for value in row]
            while vals and not vals[-1].strip():
                vals.pop()
            if any(v.strip() for v in vals):
                rows.append(vals)
            if len(rows) > 2001:
                raise ValueError("The worksheet exceeds the 2,000-row limit.")
        wb.close()
    except ValueError as exc:
        return jsonify(ok=False, error=str(exc)), 400
    except Exception:
        return jsonify(ok=False, error="The Excel file could not be read. Upload a valid, unencrypted .xlsx workbook."), 400

    if len(rows) < 2:
        return jsonify(ok=False, error="The first worksheet must contain a header row and at least one data row."), 400

    width = max(len(r) for r in rows)
    headers = [(rows[0][i].strip() if i < len(rows[0]) else "") or f"Column_{i + 1}" for i in range(width)]
    headers = [h[:100] for h in headers]
    seen = {}
    unique = []
    for h in headers:
        seen[h] = seen.get(h, 0) + 1
        unique.append(h if seen[h] == 1 else f"{h}_{seen[h]}")

    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(unique)
    for row in rows[1:]:
        writer.writerow([(row[i] if i < len(row) else "")[:2000] for i in range(width)])
    content = buf.getvalue()
    if len(content) > 100000:
        return jsonify(ok=False, error="Converted dataset exceeds the 100,000-character limit."), 413

    name = name or Path(uploaded.filename).stem[:100] or "Excel Dataset"
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    token = make_honeytoken(content)
    dataset_id = "UDS-" + secrets.token_hex(5).upper()
    content, location = embed_honeytoken(content, token)
    saved = {
        "id": dataset_id,
        "name": name,
        "content": content,
        "honeytoken": token,
        "decoy_sample": build_hidden_decoy_sample(content, token),
        "created_at": now,
        "updated_at": now,
    }
    items = load_user_datasets(g.current_actor.email)
    items.append(saved)
    save_user_datasets(g.current_actor.email, items)
    register_dataset_honeytoken(
        token=token,
        dataset_id=dataset_id,
        dataset_name=name,
        owner_email=g.current_actor.email,
        location=location,
    )
    log_dlp_event("EMPLOYEE_EXCEL_DATASET_IMPORTED", f"Employee imported Excel dataset '{name}' ({len(rows) - 1} data rows).")
    db.session.commit()
    return jsonify(
        ok=True,
        dataset={"id": saved["id"], "name": saved["name"], "created_at": saved["created_at"], "updated_at": saved["updated_at"]},
        message=f"Excel dataset saved ({len(rows) - 1} data rows). Hidden decoy registered for administrator.",
    )


@dlp_bp.post("/api/profile/datasets/<dataset_id>/scan")
@_dlp_auth
def profile_dataset_scan(dataset_id: str):
    if g.actor_type == ACTOR_ADMIN:
        return jsonify(ok=False, error="Use the administrator document scanner for admin workspaces."), 400
    items = load_user_datasets(g.current_actor.email)
    d = next((x for x in items if x.get("id") == dataset_id), None)
    if not d:
        return jsonify(ok=False, error="Dataset not found in your profile."), 404
    scan_text = remove_honeytoken_from_content(d.get("content", ""), d.get("honeytoken", ""))
    result = detect_prompt_lines(scan_text, source=f"Employee profile dataset: {d['name']}")
    findings = result.get("findings", [])
    log_dlp_event(
        "PROFILE_DATASET_SCANNED",
        json.dumps({"dataset_id": dataset_id, "line_count": result.get("line_count", 0), "findings": len(findings)}),
    )
    db.session.commit()
    return jsonify(
        ok=True,
        dataset_name=d["name"],
        line_count=result.get("line_count", 0),
        findings=findings,
        suspicious_count=len(findings),
        raw_text_saved=False,
    )


# --- Approval-Gated Website-Only Domain Documents ---

@dlp_bp.get("/domain-documents")
def domain_documents_page():
    if not getattr(g, "current_actor", None):
        return redirect(url_for("auth.unified_login"))
    if g.actor_type == ACTOR_EMPLOYEE and not session.get("data_unlocked"):
        return redirect(url_for("dlp.access_gate"))
    return render_template("dlp/domain_documents.html")


@dlp_bp.get("/api/domain-documents")
@_dlp_auth
def domain_documents_list():
    if g.actor_type != ACTOR_ADMIN and not session.get("data_unlocked"):
        return jsonify(ok=False, error="Complete the security question before opening domain documents.", redirect="/access"), 403
    own = _domain_for_user()
    docs = domain_document_catalog()
    if g.actor_type != ACTOR_ADMIN:
        docs = [d for d in docs if d["domain"] == own]
    reqs = load_doc_requests()
    email = g.current_actor.email.lower()
    result = []
    for d in docs:
        latest = next((r for r in reversed(reqs) if r.get("document_id") == d["id"] and (r.get("email") or "").lower() == email), None)
        result.append(
            {k: v for k, v in d.items() if k != "content"}
            | {
                "access_status": "ADMIN ACCESS"
                if g.actor_type == ACTOR_ADMIN
                else (latest.get("status", "NOT REQUESTED") if latest else "NOT REQUESTED")
            }
        )
    return jsonify(ok=True, documents=result, admin=(g.actor_type == ACTOR_ADMIN))


@dlp_bp.post("/api/domain-documents/<doc_id>/request")
@_dlp_auth
def request_domain_document(doc_id: str):
    if g.actor_type != ACTOR_ADMIN and not session.get("data_unlocked"):
        return jsonify(ok=False, error="Complete the security question before requesting a document.", redirect="/access"), 403
    docs = domain_document_catalog()
    d = next((x for x in docs if x["id"] == doc_id), None)
    if not d:
        return jsonify(ok=False, error="Document not found."), 404
    if g.actor_type != ACTOR_ADMIN and d["domain"] != _domain_for_user():
        code, rem = issue_domain_lock(g.current_actor.email, d["domain"])
        return jsonify(ok=False, error="Unauthorized document request recorded.", locked=True, remaining=rem, incident_id=code), 423

    ttl = int(current_app.config.get("DOC_CODE_TTL", 600))
    if g.actor_type == ACTOR_ADMIN:
        access = session.get("document_access", {}).copy()
        access[doc_id] = int(time.time()) + ttl
        session["document_access"] = access
        return jsonify(ok=True, admin_access=True, message="Administrator access granted.")

    items = load_doc_requests()
    email = g.current_actor.email.lower()
    old = next(
        (
            r
            for r in reversed(items)
            if r.get("document_id") == doc_id
            and (r.get("email") or "").lower() == email
            and r.get("status") == "PENDING"
            and int(r.get("expires_at", 0)) > int(time.time())
        ),
        None,
    )
    if old:
        return jsonify(
            ok=True,
            request_id=old["request_id"],
            message="Your request is already waiting for administrator approval. Ask the administrator for the displayed access code.",
        )

    code = secrets.token_hex(3).upper()
    now = int(time.time())
    item = {
        "request_id": "REQ-" + secrets.token_hex(4).upper(),
        "document_id": doc_id,
        "document_name": d["name"],
        "domain": d["domain"],
        "email": g.current_actor.email,
        "employee_name": g.current_actor.full_name,
        "code": code,
        "status": "PENDING",
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
        "expires_at": now + ttl,
        "used_at": None,
    }
    items.append(item)
    save_doc_requests(items)
    log_dlp_event("DOCUMENT_ACCESS_REQUEST", f"Request {item['request_id']} for {d['name']} submitted; code is visible to admin only.")
    db.session.commit()
    return jsonify(
        ok=True,
        request_id=item["request_id"],
        message="Request sent to the administrator dashboard. The code is visible to the administrator only and expires in 10 minutes.",
    )


@dlp_bp.post("/api/domain-documents/<doc_id>/unlock")
@_dlp_auth
def unlock_domain_document(doc_id: str):
    if g.actor_type != ACTOR_ADMIN and not session.get("data_unlocked"):
        return jsonify(ok=False, error="Complete the security question before entering an access code.", redirect="/access"), 403
    d = next((x for x in domain_document_catalog() if x["id"] == doc_id), None)
    if not d:
        return jsonify(ok=False, error="Document not found."), 404
    ttl = int(current_app.config.get("DOC_CODE_TTL", 600))
    if g.actor_type == ACTOR_ADMIN:
        access = session.get("document_access", {}).copy()
        access[doc_id] = int(time.time()) + ttl
        session["document_access"] = access
        return jsonify(ok=True, message="Administrator access granted.")
    if d["domain"] != _domain_for_user():
        return jsonify(ok=False, error="Document is outside your authorized domain."), 403

    code = str((request.get_json(silent=True) or {}).get("code", "")).strip().upper()
    items = load_doc_requests()
    match = next(
        (
            r
            for r in reversed(items)
            if r.get("document_id") == doc_id
            and (r.get("email") or "").lower() == g.current_actor.email.lower()
            and r.get("status") == "PENDING"
        ),
        None,
    )
    if not match or int(match.get("expires_at", 0)) < int(time.time()):
        return jsonify(ok=False, error="No active approval request exists. Request access again."), 403
    if not hmac.compare_digest(code, match.get("code", "")):
        return jsonify(ok=False, error="The administrator access code is incorrect."), 403

    match["status"] = "APPROVED"
    match["used_at"] = int(time.time())
    save_doc_requests(items)
    access = session.get("document_access", {}).copy()
    access[doc_id] = int(time.time()) + ttl
    session["document_access"] = access
    log_dlp_event("DOCUMENT_ACCESS_APPROVED", f"{g.current_actor.email} entered the administrator-issued code for {d['name']}.")
    db.session.commit()
    return jsonify(ok=True, message="Access approved. The document is available in the website viewer only; no file download is provided.")


@dlp_bp.get("/api/domain-documents/<doc_id>/view")
@_dlp_auth
def view_domain_document(doc_id: str):
    if g.actor_type != ACTOR_ADMIN and not session.get("data_unlocked"):
        return jsonify(ok=False, error="Complete the security question before viewing documents.", redirect="/access"), 403
    d = next((x for x in domain_document_catalog() if x["id"] == doc_id), None)
    if not d:
        return jsonify(ok=False, error="Document not found."), 404
    if g.actor_type != ACTOR_ADMIN and d["domain"] != _domain_for_user():
        return jsonify(ok=False, error="Document is outside your authorized domain."), 403
    expiry = int(session.get("document_access", {}).get(doc_id, 0) or 0)
    if g.actor_type != ACTOR_ADMIN and expiry < int(time.time()):
        return jsonify(ok=False, error="Access has not been approved or has expired."), 403
    return jsonify(ok=True, document={"id": d["id"], "name": d["name"], "domain": d["domain"], "content": d["content"]}, download_available=False)


@dlp_bp.post("/api/domain-documents/<doc_id>/scan")
@_dlp_auth
def scan_domain_document(doc_id: str):
    if g.actor_type != ACTOR_ADMIN and not session.get("data_unlocked"):
        return jsonify(ok=False, error="Complete the security question before scanning documents.", redirect="/access"), 403
    d = next((x for x in domain_document_catalog() if x["id"] == doc_id), None)
    if not d:
        return jsonify(ok=False, error="Document not found."), 404
    if g.actor_type != ACTOR_ADMIN and d["domain"] != _domain_for_user():
        return jsonify(ok=False, error="Document is outside your authorized domain."), 403
    expiry = int(session.get("document_access", {}).get(doc_id, 0) or 0)
    if g.actor_type != ACTOR_ADMIN and expiry < int(time.time()):
        return jsonify(ok=False, error="Access has not been approved or has expired."), 403

    classified = classify_lines(d["content"], f"Website document: {d['name']}", max_lines=5000)
    findings = [x for x in classified.get("lines", []) if x.get("classification") == "POTENTIAL PROMPT INJECTION"]
    log_dlp_event(
        "DOMAIN_DOCUMENT_SCANNED",
        json.dumps({"document_id": doc_id, "domain": d["domain"], "lines_checked": len(classified.get("lines", [])), "potential_injection_lines": len(findings)}),
    )
    db.session.commit()
    return jsonify(
        ok=True,
        document_name=d["name"],
        line_count=len(classified.get("lines", [])),
        suspicious_count=len(findings),
        findings=findings,
        lines=classified.get("lines", []),
        raw_document_saved=False,
        download_available=False,
    )


# --- Combined Prompt Scanner & Line-Level Document Classifier ---

@dlp_bp.post("/api/prompt-scan")
@_dlp_auth
def prompt_scan_api():
    payload = request.get_json(silent=True) or {}
    text = str(payload.get("text") or "")
    if not text.strip():
        return jsonify(ok=False, error="Enter text to scan."), 400
    if len(text) > 100000:
        return jsonify(ok=False, error="Text is too long. Maximum is 100,000 characters."), 413

    classified = classify_lines(text, source="Prompt / Text Input", max_lines=5000)
    line_results = []
    for item in classified.get("lines", []):
        shown = dict(item)
        shown["matched_text"] = re.sub(r"(?<!\d)(?:\d[ -]?){6,19}(?!\d)", "[REDACTED NUMBER]", shown.get("matched_text", ""))
        shown.pop("normalized_text", None)
        line_results.append(shown)

    findings = []
    for x in line_results:
        if x["classification"] == "POTENTIAL PROMPT INJECTION":
            f_item = dict(x)
            f_item["reason"] = f_item.get("explanation", "Suspicious prompt instruction pattern matched.")
            findings.append(f_item)

    if findings:
        highest = max(findings, key=lambda x: {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(x.get("severity"), 0))
        categories = sorted({x.get("category", "Prompt Injection") for x in findings})
        status = "POTENTIAL INJECTION"
        category = ", ".join(categories)
        severity = highest.get("severity", "HIGH")
        confidence = max(int(x.get("confidence", 0)) for x in findings)
        reason = f"Detected {len(findings)} line(s) matching prompt-injection patterns: {category}."
        actor = g.current_actor
        actor_code = getattr(actor, "employee_code", getattr(actor, "admin_code", getattr(actor, "email", "SYSTEM")))
        create_unified_alert(
            category="Prompt Injection",
            alert_type="PROMPT_INJECTION_DETECTED",
            severity=severity,
            actor_type=g.actor_type or "EMPLOYEE",
            actor_code=actor_code,
            affected_user=f"{actor.full_name} ({actor.email})" if actor else "SYSTEM",
            session_id=getattr(g, "current_session", None).id if getattr(g, "current_session", None) else None,
            session_code=getattr(g, "current_session", None).session_code if getattr(g, "current_session", None) else "",
            source="Line Classifier (Text Scan)",
            action_taken="Flagged in Line Classifier",
            title=f"Prompt Injection Flagged ({len(findings)} suspicious line(s))",
            description=f"{reason} First match: {findings[0].get('matched_text', '')[:120]}",
            dedupe_key=f"PI-TEXT:{actor_code}:{category}",
            notify_admin=True,
        )
    else:
        status, category, severity, confidence = "CLEAR", "No configured pattern matched", "NONE", 0
        reason = "No suspicious prompt-injection instructions were found in the submitted text."

    log_dlp_event(
        "PROMPT_SCANNER_TEXT_SCAN",
        json.dumps({"characters_scanned": len(text), "lines_scanned": len(line_results), "findings": len(findings), "signature_library_size": len(THREAT_SIGNATURES)}),
    )
    db.session.commit()
    return jsonify(
        ok=True,
        status=status,
        category=category,
        severity=severity,
        confidence=confidence,
        reason=reason,
        findings=findings,
        lines=line_results,
        line_count=len(line_results),
        suspicious_count=len(findings),
        signature_count=len(THREAT_SIGNATURES),
        raw_text_saved=False,
    )


@dlp_bp.get("/document-scanner")
def document_scanner_page():
    if not getattr(g, "current_actor", None):
        return redirect(url_for("auth.unified_login"))
    return render_template("dlp/document_scanner.html", signature_count=len(THREAT_SIGNATURES))


@dlp_bp.post("/api/document-scan")
@_dlp_auth
def document_scan_api():
    if g.actor_type != ACTOR_ADMIN and not session.get("data_unlocked"):
        return jsonify(ok=False, error="Complete the security question before scanning documents.", redirect="/access"), 403

    f = request.files.get("document")
    if not f or not f.filename:
        return jsonify(ok=False, error="Choose a document to scan."), 400
    filename = Path(f.filename).name
    if Path(filename).suffix.lower() not in DOCUMENT_EXTENSIONS:
        return jsonify(ok=False, error="Supported formats: XLSX, CSV, PDF, DOCX, TXT, PNG, JPG."), 400
    raw = f.read(MAX_LINE_SCAN_BYTES + 1)
    if len(raw) > MAX_LINE_SCAN_BYTES:
        return jsonify(ok=False, error="Maximum upload size is 8 MB."), 413

    try:
        parts, chars, truncated = extract_memory_document(filename, raw)
    except ValueError as exc:
        return jsonify(ok=False, error=str(exc)), 400

    line_results = []
    line_cap_truncated = False
    for part in parts:
        remaining = 5000 - len(line_results)
        if remaining <= 0:
            line_cap_truncated = True
            break
        res = classify_lines(part.get("text", ""), part.get("location", "document"), max_lines=remaining)
        line_cap_truncated = line_cap_truncated or res.get("truncated", False)
        for item in res["lines"]:
            shown = dict(item)
            shown["matched_text"] = re.sub(r"(?<!\d)(?:\d[ -]?){6,19}(?!\d)", "[REDACTED NUMBER]", shown.get("matched_text", ""))
            shown.pop("normalized_text", None)
            line_results.append(shown)

    suspicious = [x for x in line_results if x["classification"] == "POTENTIAL PROMPT INJECTION"]
    if suspicious:
        highest = max(suspicious, key=lambda x: {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(x.get("severity"), 0))
        categories = sorted({x.get("category", "Prompt Injection") for x in suspicious})
        actor = g.current_actor
        actor_code = getattr(actor, "employee_code", getattr(actor, "admin_code", getattr(actor, "email", "SYSTEM")))
        create_unified_alert(
            category="Prompt Injection",
            alert_type="DOCUMENT_PROMPT_INJECTION",
            severity=highest.get("severity", "HIGH"),
            actor_type=g.actor_type or "EMPLOYEE",
            actor_code=actor_code,
            affected_user=f"{actor.full_name} ({actor.email})" if actor else "SYSTEM",
            session_id=getattr(g, "current_session", None).id if getattr(g, "current_session", None) else None,
            session_code=getattr(g, "current_session", None).session_code if getattr(g, "current_session", None) else "",
            source=f"Line Classifier ({filename})",
            action_taken="Flagged in Line Classifier",
            title=f"Prompt Injection Found in {filename} ({len(suspicious)} line(s))",
            description=f"Detected {', '.join(categories)} across {len(suspicious)} suspicious line(s) in {filename}.",
            dedupe_key=f"PI-DOC:{actor_code}:{filename}",
            notify_admin=True,
        )
    log_dlp_event(
        "PROMPT_INJECTION_LINE_CLASSIFICATION",
        json.dumps({"filename": filename, "lines_checked": len(line_results), "potential_injection_lines": len(suspicious)}),
    )
    db.session.commit()
    return jsonify(
        ok=True,
        filename=filename,
        lines=line_results,
        findings=suspicious,
        line_count=len(line_results),
        suspicious_count=len(suspicious),
        characters_scanned=chars,
        truncated=bool(truncated or line_cap_truncated),
        mode="line-level prompt-injection classification only",
        risk_score_calculated=False,
        sensitivity_assessed=False,
        action_decision_made=False,
        raw_document_saved=False,
    )


# --- Admin Honeytokens, Lockdown Alerts, Incident Unlock & Domain Management ---

@dlp_bp.get("/admin/honeytokens")
def admin_honeytokens_page():
    if not getattr(g, "current_actor", None) or g.actor_type != ACTOR_ADMIN:
        return redirect(url_for("auth.unified_login"))
    return redirect(url_for("admin.datasets"))


@dlp_bp.get("/api/admin/honeytokens")
@_dlp_admin
def api_admin_honeytokens():
    registry = load_honeytokens()
    db_tokens = [
        {
            "token_code": h.token_code,
            "token_type": h.token_type,
            "decoy_label": h.decoy_label,
            "decoy_identifier": h.decoy_identifier,
            "trigger_count": h.trigger_count,
            "last_triggered_at": h.last_triggered_at.strftime("%Y-%m-%d %H:%M") if h.last_triggered_at else None,
        }
        for h in HoneyToken.query.all()
    ]
    return jsonify(
        ok=True,
        tokens=registry.get("tokens", []),
        placements=registry.get("placements", []),
        db_tokens=db_tokens,
    )


@dlp_bp.get("/api/lock-incidents")
@_dlp_admin
def api_lock_incidents():
    p = Path(current_app.config["SECURITY_EVENTS_JSONL"])
    out = []
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines()[-250:]:
            try:
                item = json.loads(line)
                if any(k in str(item.get("event", "")) for k in ("LOCK", "UNAUTHORIZED", "HONEYTOKEN")):
                    detail = str(item.get("detail", ""))
                    m = re.search(r"unlock_code=([A-Z0-9-]+)", detail)
                    out.append({
                        "event": item.get("event", "Security incident"),
                        "email": item.get("email", "unknown"),
                        "detail": detail,
                        "unlock_code": m.group(1) if m else "Use incident unlock",
                        "time": item.get("time", ""),
                    })
            except Exception:
                pass
    for r in load_doc_requests():
        if r.get("status") == "PENDING":
            out.append({
                "event": "DOCUMENT_ACCESS_REQUEST",
                "email": r.get("email"),
                "detail": f"Request to view {r.get('document_name')} ({r.get('domain')}) · request {r.get('request_id')}",
                "unlock_code": r.get("code", ""),
                "time": r.get("created_at", ""),
            })
    return jsonify(ok=True, incidents=list(reversed(out[-100:])))


@dlp_bp.post("/api/admin/unlock-account")
@_dlp_admin
def api_admin_unlock_account():
    d = request.get_json(silent=True) or {}
    ok, msg = release_incident_lock(d.get("email", ""), d.get("code", ""))
    if not ok:
        status = 404 if "No active lock" in msg else 403
        return jsonify(ok=False, error=msg), status
    return jsonify(ok=True, message=msg)


@dlp_bp.get("/api/events")
@_dlp_admin
def api_events():
    p = Path(current_app.config["SECURITY_EVENTS_JSONL"])
    out = []
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines()[-80:]:
            try:
                out.append(json.loads(line))
            except Exception:
                pass
    return jsonify(ok=True, events=list(reversed(out)))


@dlp_bp.get("/api/financial-admin")
@_dlp_admin
def api_financial_admin():
    rows = read_csv_rows(legacy_financial_path())
    cols = list(rows[0]) if rows else []
    return jsonify(ok=True, columns=cols, rows=rows)


@dlp_bp.post("/api/financial")
@_dlp_admin
def api_financial_save():
    rows = (request.get_json(silent=True) or {}).get("rows", [])
    if not rows:
        return jsonify(ok=False, error="Dataset cannot be empty."), 400
    write_csv_rows(legacy_financial_path(), rows, list(rows[0]))
    log_dlp_event("FINANCIAL_DATASET_UPDATED", "Admin edited legacy financial dataset.")
    db.session.commit()
    return jsonify(ok=True)
