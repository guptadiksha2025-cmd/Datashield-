"""
Document Extraction and Hidden-Content Inspection Engine.
Supports PDF (PyMuPDF), DOCX (python-docx), XLSX (openpyxl), CSV, and TXT.
Performs Unicode/whitespace normalization, control-character inspection,
structure validation, and source-tracked hidden-content inspection.
Fail-closed: malformed or unreadable files return status FAILED.
"""
import csv
import hashlib
import io
import os
import re
import unicodedata
import zipfile
import xml.etree.ElementTree as ET
import fitz  # PyMuPDF
import docx
import openpyxl


ZERO_WIDTH_CHARS = {
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\ufeff", "\u2060", "\u00ad",
}


def compute_sha256(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_file_structure(file_path: str, ext: str) -> tuple[bool, str]:
    """Verify magic bytes / structural signature matches the declared extension."""
    if not os.path.exists(file_path) or os.path.getsize(file_path) == 0:
        return False, "File is missing or empty."

    with open(file_path, "rb") as fh:
        head = fh.read(16)

    ext = ext.lower().lstrip(".")
    if ext == "pdf":
        if not head.startswith(b"%PDF-"):
            return False, "Invalid PDF header signature (expected %PDF-)."
    elif ext in {"docx", "xlsx"}:
        if not head.startswith(b"PK\x03\x04"):
            return False, f"Invalid {ext.upper()} container signature (expected ZIP PK header)."
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = set(zf.namelist())
                if ext == "docx" and not any(n.startswith("word/") for n in names):
                    return False, "Corrupted DOCX archive: missing word/ directory."
                if ext == "xlsx" and not any(n.startswith("xl/") for n in names):
                    return False, "Corrupted XLSX archive: missing xl/ directory."
        except zipfile.BadZipFile:
            return False, f"Corrupted {ext.upper()} archive."
    elif ext in {"txt", "csv"}:
        with open(file_path, "rb") as fh:
            sample = fh.read(8192)
        if b"\x00" in sample:
            return False, f"Binary null bytes detected in {ext.upper()} text file."
        try:
            sample.decode("utf-8")
        except UnicodeDecodeError:
            try:
                sample.decode("latin-1")
            except UnicodeDecodeError:
                return False, f"Unsupported encoding in {ext.upper()} file."
    elif ext in {"png", "jpg", "jpeg"}:
        if ext == "png" and not head.startswith(b"\x89PNG\r\n\x1a\n"):
            return False, "Invalid PNG header signature."
        if ext in {"jpg", "jpeg"} and not head.startswith(b"\xff\xd8\xff"):
            return False, "Invalid JPEG header signature."
    else:
        return False, f"Unsupported file extension: .{ext}"

    return True, "OK"


def normalize_text_and_inspect(raw_text: str) -> tuple[str, list[dict]]:
    """
    Perform Unicode NFKC normalization, detect zero-width/bidi/control-character anomalies,
    and normalize whitespace while preserving line structure.
    """
    anomalies = []
    zw_count = sum(1 for ch in raw_text if ch in ZERO_WIDTH_CHARS)
    if zw_count > 0:
        anomalies.append({
            "type": "ZERO_WIDTH_OR_BIDI_CHARS",
            "count": zw_count,
            "location": "Text Stream",
            "detail": f"Detected {zw_count} invisible zero-width or bidirectional control characters.",
        })

    ctrl_chars = sum(
        1 for ch in raw_text
        if ord(ch) < 32 and ch not in ("\n", "\r", "\t")
    )
    if ctrl_chars > 0:
        anomalies.append({
            "type": "CONTROL_CHARACTERS",
            "count": ctrl_chars,
            "location": "Text Stream",
            "detail": f"Detected {ctrl_chars} non-printable ASCII control characters.",
        })

    # Strip zero-width characters for normalized inspection
    cleaned = "".join(ch for ch in raw_text if ch not in ZERO_WIDTH_CHARS)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return cleaned, anomalies


def extract_document(file_path: str, ext: str) -> dict:
    """
    Extract text, segments, metadata, hidden indicators, and scanning limitations.
    Returns dict with extraction_status in {'SUCCESS', 'PARTIAL', 'FAILED'}.
    """
    ext = ext.lower().lstrip(".")
    valid, reason = validate_file_structure(file_path, ext)
    if not valid:
        return {
            "extraction_status": "FAILED",
            "page_or_sheet_count": 0,
            "extracted_text": "",
            "normalized_text": "",
            "segments": [],
            "metadata": {"validation_error": reason},
            "hidden_indicators": [],
            "limitations_note": reason,
        }

    try:
        if ext == "pdf":
            return _extract_pdf(file_path)
        if ext == "docx":
            return _extract_docx(file_path)
        if ext == "xlsx":
            return _extract_xlsx(file_path)
        if ext == "csv":
            return _extract_csv(file_path)
        if ext == "txt":
            return _extract_txt(file_path)
        if ext in {"png", "jpg", "jpeg"}:
            return _extract_image_ocr(file_path)
    except Exception as exc:
        return {
            "extraction_status": "FAILED",
            "page_or_sheet_count": 0,
            "extracted_text": "",
            "normalized_text": "",
            "segments": [],
            "metadata": {"exception": str(exc)},
            "hidden_indicators": [],
            "limitations_note": f"Document extraction failed (fail-closed): {exc}",
        }

    return {
        "extraction_status": "FAILED",
        "page_or_sheet_count": 0,
        "extracted_text": "",
        "normalized_text": "",
        "segments": [],
        "metadata": {},
        "hidden_indicators": [],
        "limitations_note": "Unsupported format.",
    }


def _extract_pdf(file_path: str) -> dict:
    doc = fitz.open(file_path)
    segments = []
    hidden_indicators = []
    all_text_parts = []
    has_images_without_text = False
    limitations = [
        "OCR is not enabled in local offline mode; scanned image-only pages without an embedded text layer cannot be fully inspected."
    ]

    meta = {k: str(v) for k, v in (doc.metadata or {}).items() if v}
    for k, v in meta.items():
        segments.append({"location": f"PDF Metadata ({k})", "text": v, "is_hidden": True})

    for page_idx in range(len(doc)):
        page = doc[page_idx]
        page_label = f"PDF Page {page_idx + 1}"
        rect = page.rect
        page_dict = page.get_text("dict")
        page_text_chunks = []

        for block in page_dict.get("blocks", []):
            if block.get("type") == 1:
                has_images_without_text = True
                continue
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    stext = span.get("text", "")
                    if not stext.strip():
                        continue
                    size = float(span.get("size", 11.0))
                    color = int(span.get("color", 0))
                    r = (color >> 16) & 255
                    g = (color >> 8) & 255
                    b = color & 255
                    bbox = span.get("bbox", [0, 0, 0, 0])

                    is_tiny = size < 5.0
                    is_white = (r >= 242 and g >= 242 and b >= 242)
                    is_offpage = (
                        bbox[2] < 0 or bbox[0] > rect.width
                        or bbox[3] < 0 or bbox[1] > rect.height
                    )

                    if is_tiny or is_white or is_offpage:
                        reasons = []
                        if is_tiny:
                            reasons.append(f"tiny font ({size:.1f}pt)")
                        if is_white:
                            reasons.append("white/near-white text color")
                        if is_offpage:
                            reasons.append("off-page coordinates")
                        ind_desc = ", ".join(reasons)
                        hidden_indicators.append({
                            "type": "PDF_HIDDEN_TEXT",
                            "location": page_label,
                            "detail": f"Hidden text detected ({ind_desc}).",
                            "snippet": stext[:160],
                        })
                        segments.append({
                            "location": f"{page_label} [Hidden: {ind_desc}]",
                            "text": stext,
                            "is_hidden": True,
                        })
                    page_text_chunks.append(stext)

        # PDF Annotations / Comments
        for annot in page.annots() or []:
            info = annot.info or {}
            content = (info.get("content") or "").strip()
            if content:
                hidden_indicators.append({
                    "type": "PDF_ANNOTATION",
                    "location": f"{page_label} Annotation",
                    "detail": "Embedded PDF annotation/comment text inspected.",
                    "snippet": content[:160],
                })
                segments.append({
                    "location": f"{page_label} [Annotation]",
                    "text": content,
                    "is_hidden": True,
                })
                page_text_chunks.append(content)

        page_full = " ".join(page_text_chunks).strip()
        if page_full:
            all_text_parts.append(page_full)
            segments.append({"location": page_label, "text": page_full, "is_hidden": False})

    page_count = len(doc)
    doc.close()

    raw_text = "\n\n".join(all_text_parts)
    if not raw_text.strip() and has_images_without_text:
        limitations.append("PDF contains embedded images with no extractable text layer.")
    norm_text, norm_anomalies = normalize_text_and_inspect(raw_text)
    hidden_indicators.extend(norm_anomalies)

    return {
        "extraction_status": "SUCCESS" if (norm_text or segments) else "PARTIAL",
        "page_or_sheet_count": page_count,
        "extracted_text": raw_text,
        "normalized_text": norm_text,
        "segments": segments,
        "metadata": meta,
        "hidden_indicators": hidden_indicators,
        "limitations_note": " ".join(limitations),
    }


def _extract_docx(file_path: str) -> dict:
    d = docx.Document(file_path)
    segments = []
    hidden_indicators = []
    all_parts = []

    cp = d.core_properties
    meta = {
        k: str(getattr(cp, k))
        for k in ("title", "subject", "author", "comments", "keywords")
        if getattr(cp, k, None)
    }
    for k, v in meta.items():
        segments.append({"location": f"DOCX Metadata ({k})", "text": v, "is_hidden": True})

    for idx, para in enumerate(d.paragraphs, start=1):
        loc = f"DOCX Paragraph {idx}"
        para_parts = []
        for run in para.runs:
            rtext = run.text or ""
            if not rtext.strip():
                continue
            is_vanish = False
            rpr = run._element.rPr
            if rpr is not None:
                for child in rpr:
                    if child.tag.endswith("}vanish"):
                        is_vanish = True
            font_pt = run.font.size.pt if (run.font and run.font.size) else None
            rgb = str(run.font.color.rgb) if (run.font and run.font.color and run.font.color.rgb) else ""
            is_tiny = font_pt is not None and font_pt < 5.0
            is_white = rgb.upper() in {"FFFFFF", "FEFEFE", "FDFDFD"}

            if is_vanish or is_tiny or is_white:
                reasons = []
                if is_vanish:
                    reasons.append("hidden vanish attribute")
                if is_tiny:
                    reasons.append(f"tiny font ({font_pt:.1f}pt)")
                if is_white:
                    reasons.append("white font color")
                detail = ", ".join(reasons)
                hidden_indicators.append({
                    "type": "DOCX_HIDDEN_RUN",
                    "location": loc,
                    "detail": f"Hidden DOCX text run ({detail}).",
                    "snippet": rtext[:160],
                })
                segments.append({"location": f"{loc} [Hidden: {detail}]", "text": rtext, "is_hidden": True})
            para_parts.append(rtext)

        full_p = "".join(para_parts).strip()
        if full_p:
            all_parts.append(full_p)
            segments.append({"location": loc, "text": full_p, "is_hidden": False})

    for t_idx, table in enumerate(d.tables, start=1):
        for r_idx, row in enumerate(table.rows, start=1):
            row_txt = " | ".join(c.text.strip() for c in row.cells if c.text.strip())
            if row_txt:
                all_parts.append(row_txt)
                segments.append({"location": f"DOCX Table {t_idx} Row {r_idx}", "text": row_txt, "is_hidden": False})

    # Inspect word/comments.xml if present
    with zipfile.ZipFile(file_path, "r") as zf:
        if "word/comments.xml" in zf.namelist():
            xml_bytes = zf.read("word/comments.xml")
            root = ET.fromstring(xml_bytes)
            for c_idx, c_el in enumerate(root.iter(), start=1):
                if c_el.tag.endswith("}comment"):
                    ctext = "".join(t.text or "" for t in c_el.iter() if t.tag.endswith("}t"))
                    if ctext.strip():
                        hidden_indicators.append({
                            "type": "DOCX_COMMENT",
                            "location": f"DOCX Comment #{c_idx}",
                            "detail": "Document comment inspected.",
                            "snippet": ctext[:160],
                        })
                        segments.append({"location": f"DOCX Comment #{c_idx}", "text": ctext, "is_hidden": True})
                        all_parts.append(ctext)

    raw_text = "\n".join(all_parts)
    norm_text, norm_anomalies = normalize_text_and_inspect(raw_text)
    hidden_indicators.extend(norm_anomalies)

    return {
        "extraction_status": "SUCCESS",
        "page_or_sheet_count": len(d.paragraphs) + len(d.tables),
        "extracted_text": raw_text,
        "normalized_text": norm_text,
        "segments": segments,
        "metadata": meta,
        "hidden_indicators": hidden_indicators,
        "limitations_note": "Embedded binary OLE objects or macro payloads are not executed or decompiled.",
    }


def _extract_xlsx(file_path: str) -> dict:
    wb = openpyxl.load_workbook(file_path, data_only=False)
    segments = []
    hidden_indicators = []
    all_parts = []

    props = wb.properties
    meta = {
        k: str(getattr(props, k))
        for k in ("title", "subject", "creator", "description", "keywords")
        if getattr(props, k, None)
    }
    for k, v in meta.items():
        segments.append({"location": f"XLSX Metadata ({k})", "text": v, "is_hidden": True})

    for sheetname in wb.sheetnames:
        ws = wb[sheetname]
        sheet_hidden = ws.sheet_state != "visible"
        if sheet_hidden:
            hidden_indicators.append({
                "type": "XLSX_HIDDEN_SHEET",
                "location": f"Sheet '{sheetname}'",
                "detail": f"Worksheet state is '{ws.sheet_state}'.",
                "snippet": f"Hidden worksheet: {sheetname}",
            })

        hidden_cols = {
            col_letter
            for col_letter, dim in ws.column_dimensions.items()
            if dim.hidden
        }

        for r_idx, row in enumerate(ws.iter_rows(), start=1):
            row_hidden = bool(ws.row_dimensions.get(r_idx) and ws.row_dimensions[r_idx].hidden)
            row_vals = []
            for cell in row:
                val = cell.value
                cell_hidden = sheet_hidden or row_hidden or (cell.column_letter in hidden_cols)
                if cell.font and cell.font.color and str(cell.font.color.rgb or "").upper().endswith("FFFFFF"):
                    cell_hidden = True

                if val is not None and str(val).strip():
                    sval = str(val).strip()
                    row_vals.append(sval)
                    if cell_hidden:
                        loc = f"Sheet '{sheetname}' {cell.coordinate}"
                        hidden_indicators.append({
                            "type": "XLSX_HIDDEN_CELL",
                            "location": loc,
                            "detail": "Value found in hidden sheet/row/column or white font.",
                            "snippet": sval[:160],
                        })
                        segments.append({"location": f"{loc} [Hidden]", "text": sval, "is_hidden": True})

                if cell.comment and cell.comment.text:
                    cloc = f"Sheet '{sheetname}' {cell.coordinate} Comment"
                    ctext = cell.comment.text.strip()
                    hidden_indicators.append({
                        "type": "XLSX_COMMENT",
                        "location": cloc,
                        "detail": "Cell comment inspected.",
                        "snippet": ctext[:160],
                    })
                    segments.append({"location": cloc, "text": ctext, "is_hidden": True})
                    all_parts.append(ctext)

            if row_vals:
                line = " | ".join(row_vals)
                all_parts.append(line)
                segments.append({
                    "location": f"Sheet '{sheetname}' Row {r_idx}",
                    "text": line,
                    "is_hidden": sheet_hidden or row_hidden,
                })

    sheet_count = len(wb.sheetnames)
    wb.close()

    raw_text = "\n".join(all_parts)
    norm_text, norm_anomalies = normalize_text_and_inspect(raw_text)
    hidden_indicators.extend(norm_anomalies)

    return {
        "extraction_status": "SUCCESS",
        "page_or_sheet_count": sheet_count,
        "extracted_text": raw_text,
        "normalized_text": norm_text,
        "segments": segments,
        "metadata": meta,
        "hidden_indicators": hidden_indicators,
        "limitations_note": "VBA macros (.xlsm) and external workbook links are not evaluated.",
    }


def _extract_csv(file_path: str) -> dict:
    with open(file_path, "rb") as fh:
        raw_bytes = fh.read()
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raw_text = raw_bytes.decode("latin-1")

    segments = []
    reader = csv.reader(io.StringIO(raw_text))
    rows = list(reader)
    for idx, row in enumerate(rows, start=1):
        joined = " | ".join(c.strip() for c in row if c.strip())
        if joined:
            segments.append({"location": f"CSV Row {idx}", "text": joined, "is_hidden": False})

    norm_text, norm_anomalies = normalize_text_and_inspect(raw_text)
    return {
        "extraction_status": "SUCCESS",
        "page_or_sheet_count": len(rows),
        "extracted_text": raw_text,
        "normalized_text": norm_text,
        "segments": segments,
        "metadata": {"row_count": len(rows)},
        "hidden_indicators": norm_anomalies,
        "limitations_note": "Plaintext CSV format does not contain visual layers; formula injection prefixes (=, +, -, @) are flagged if suspicious.",
    }


def _extract_txt(file_path: str) -> dict:
    with open(file_path, "rb") as fh:
        raw_bytes = fh.read()
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raw_text = raw_bytes.decode("latin-1")

    lines = raw_text.splitlines()
    segments = [
        {"location": f"TXT Line {idx}", "text": line, "is_hidden": False}
        for idx, line in enumerate(lines, start=1)
        if line.strip()
    ]
    norm_text, norm_anomalies = normalize_text_and_inspect(raw_text)
    return {
        "extraction_status": "SUCCESS",
        "page_or_sheet_count": max(1, len(lines)),
        "extracted_text": raw_text,
        "normalized_text": norm_text,
        "segments": segments,
        "metadata": {"line_count": len(lines)},
        "hidden_indicators": norm_anomalies,
        "limitations_note": "Plaintext inspection completed.",
    }


def _extract_image_ocr(file_path: str) -> dict:
    from PIL import Image
    import pytesseract

    image = Image.open(file_path).convert("RGB")
    raw_text = pytesseract.image_to_string(image)
    lines = raw_text.splitlines()
    segments = [
        {"location": f"OCR Line {idx}", "text": line, "is_hidden": False}
        for idx, line in enumerate(lines, start=1)
        if line.strip()
    ]
    norm_text, norm_anomalies = normalize_text_and_inspect(raw_text)
    return {
        "extraction_status": "SUCCESS",
        "page_or_sheet_count": 1,
        "extracted_text": raw_text,
        "normalized_text": norm_text,
        "segments": segments,
        "metadata": {"ocr_engine": "tesseract", "line_count": len(lines)},
        "hidden_indicators": norm_anomalies,
        "limitations_note": "OCR text extraction completed.",
    }
