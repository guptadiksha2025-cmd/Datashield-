"""Content Inspection Engine for API responses, exports, and AI outputs."""
import re
from app.constants import SENS_CONFIDENTIAL, SENS_HIGHLY_SENSITIVE, SENS_INTERNAL
from app.services.sensitivity_detector import inspect_financial_sensitivity
from app.utils import mask_account_number, mask_card, mask_email, mask_pan, mask_phone


def inspect_payload_content(text: str, resource_type: str = "API_PAYLOAD") -> dict:
    """
    Inspect text or serialized payload before delivery/export.
    Returns findings, sensitivity classification, and masked preview.
    """
    segments = [{"location": resource_type, "text": text or ""}]
    result = inspect_financial_sensitivity(segments, document_category="Bank Statement")
    findings = result["findings"]

    return {
        "contains_sensitive_data": len(findings) > 0,
        "finding_count": len(findings),
        "highest_sensitivity": result["highest_sensitivity"],
        "entity_counts": result["entity_counts"],
        "findings": findings,
        "masked_preview": mask_sensitive_text(text or ""),
    }


def mask_sensitive_text(text: str) -> tuple[str, int]:
    """
    Mask confidential identifiers in text (PANs, cards, bank accounts, phones, emails).
    Returns (masked_text, masked_replacement_count).
    """
    if not text:
        return "", 0
    count = 0

    def _sub_pan(m):
        nonlocal count
        count += 1
        return mask_pan(m.group(1))

    def _sub_card(m):
        nonlocal count
        count += 1
        return mask_card(m.group(1))

    def _sub_acct(m):
        nonlocal count
        count += 1
        return f"Account: {mask_account_number(m.group(1))}"

    def _sub_phone(m):
        nonlocal count
        count += 1
        return mask_phone(m.group(1))

    def _sub_email(m):
        nonlocal count
        count += 1
        return mask_email(m.group(1))

    out = re.sub(r"\b([A-Z]{5}[0-9]{4}[A-Z])\b", _sub_pan, text)
    out = re.sub(r"\b((?:\d{4}[-\s]?){3}\d{4})\b", _sub_card, out)
    out = re.sub(
        r"(?:account(?:\s*(?:no|number|#))?|a/c(?:\s*no)?)\s*[:\-]?\s*(\d{9,18})\b",
        _sub_acct,
        out,
        flags=re.IGNORECASE,
    )
    out = re.sub(r"(?:\+91[\s-]?|\b)([6-9]\d{9})\b", _sub_phone, out)
    out = re.sub(r"\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b", _sub_email, out)
    return out, count


def determine_sensitivity_label(entity_counts: dict, default_level: str = SENS_CONFIDENTIAL) -> str:
    if any(k in entity_counts for k in ("PAN", "CARD", "BANK_ACCOUNT", "SALARY")):
        return SENS_HIGHLY_SENSITIVE
    if entity_counts:
        return SENS_CONFIDENTIAL
    return default_level or SENS_INTERNAL
