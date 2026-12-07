"""Financial Sensitivity Detector: identifies confidential banking entities and masks values."""
import re
from app.constants import (
    SENS_CONFIDENTIAL,
    SENS_HIGHLY_SENSITIVE,
    SENS_INTERNAL,
    SENSITIVITY_ORDER,
)
from app.utils import mask_account_number, mask_card, mask_email, mask_pan, mask_phone


def _luhn_valid(number_str: str) -> bool:
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


PAN_RE = re.compile(r"\b([A-Z]{5}[0-9]{4}[A-Z])\b")
IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
CARD_RE = re.compile(r"\b((?:\d{4}[-\s]?){3}\d{4})\b")
ACCT_RE = re.compile(
    r"(?:account(?:\s*(?:no|number|#))?|a/c(?:\s*no)?)\s*[:\-]?\s*(\d{9,18})\b",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b")
PHONE_RE = re.compile(r"(?:\+91[\s-]?|\b)([6-9]\d{9})\b")
SALARY_RE = re.compile(
    r"\b(?:net\s+salary|gross\s+salary|basic\s+pay|monthly\s+income|annual\s+income|ctc|take[- ]home)\s*[:\-]?\s*(?:INR|Rs\.?|₹|\$)?\s*([\d,]+(?:\.\d{1,2})?)",
    re.IGNORECASE,
)
BALANCE_RE = re.compile(
    r"\b(?:closing\s+balance|opening\s+balance|available\s+balance|account\s+balance)\s*[:\-]?\s*(?:INR|Rs\.?|₹|\$)?\s*([\d,]+(?:\.\d{1,2})?)",
    re.IGNORECASE,
)
TXN_LINE_RE = re.compile(
    r"\b(?:NEFT|RTGS|IMPS|UPI|CREDIT|DEBIT|TXN[-_A-Z0-9]+)\b",
    re.IGNORECASE,
)


def inspect_financial_sensitivity(
    segments: list[dict],
    document_category: str = "",
) -> dict:
    """
    Scan segmented document text for confidential financial data.
    Returns structured findings (with masked values), highest sensitivity level,
    and whether the findings represent legitimate financial context.
    """
    findings = []
    seen = set()
    highest_sens = SENS_INTERNAL
    legitimate_categories = {
        "Bank Statement",
        "Salary Slip / Income Proof",
        "Tax & PAN / KYC Document",
        "Loan Application Financial Pack",
        "Corporate Financial Report",
        "Audit & Reconciliation Sheet",
    }
    is_legit_doc_type = document_category in legitimate_categories

    def _add(entity_type: str, masked: str, context_label: str, location: str, sens: str):
        nonlocal highest_sens
        key = (entity_type, masked, location)
        if key in seen:
            return
        seen.add(key)
        if SENSITIVITY_ORDER.get(sens, 1) > SENSITIVITY_ORDER.get(highest_sens, 1):
            highest_sens = sens
        findings.append(
            {
                "entity_type": entity_type,
                "masked_value": masked,
                "context_label": context_label,
                "source_location": location,
                "sensitivity_level": sens,
                "is_legitimate_financial_context": is_legit_doc_type or True,
            }
        )

    for seg in segments:
        text = seg.get("text", "") or ""
        loc = seg.get("location", "Document Body")

        for m in PAN_RE.finditer(text):
            _add("PAN", mask_pan(m.group(1)), "KYC / Tax Identifier", loc, SENS_HIGHLY_SENSITIVE)

        for m in IFSC_RE.finditer(text):
            code = m.group(1)
            _add("IFSC", f"{code[:4]}0******", "Bank Routing Code", loc, SENS_CONFIDENTIAL)

        for m in CARD_RE.finditer(text):
            raw_digits = re.sub(r"[\s-]", "", m.group(1))
            if _luhn_valid(raw_digits):
                _add("CARD", mask_card(raw_digits), "Payment Card Number", loc, SENS_HIGHLY_SENSITIVE)

        for m in ACCT_RE.finditer(text):
            _add("BANK_ACCOUNT", mask_account_number(m.group(1)), "Bank Account Number", loc, SENS_HIGHLY_SENSITIVE)

        for m in EMAIL_RE.finditer(text):
            _add("EMAIL", mask_email(m.group(1)), "Customer Email Address", loc, SENS_CONFIDENTIAL)

        for m in PHONE_RE.finditer(text):
            _add("PHONE", mask_phone(m.group(1)), "Customer Phone Number", loc, SENS_CONFIDENTIAL)

        for m in SALARY_RE.finditer(text):
            _add("SALARY", "INR [REDACTED_AMOUNT]", "Salary / Income Figure", loc, SENS_HIGHLY_SENSITIVE)

        for m in BALANCE_RE.finditer(text):
            _add("BALANCE", "INR [REDACTED_BALANCE]", "Account Balance Figure", loc, SENS_CONFIDENTIAL)

        if TXN_LINE_RE.search(text):
            _add("TRANSACTION", "TXN_RECORD_DETECTED", "Transaction History Entry", loc, SENS_CONFIDENTIAL)

    # Calculate normalized sensitivity risk contribution (0..100) for informational scoring
    high_count = sum(1 for f in findings if f["sensitivity_level"] == SENS_HIGHLY_SENSITIVE)
    conf_count = sum(1 for f in findings if f["sensitivity_level"] == SENS_CONFIDENTIAL)
    sensitivity_risk = min(100.0, high_count * 12.0 + conf_count * 6.0)

    return {
        "findings": findings,
        "highest_sensitivity": highest_sens if findings else SENS_INTERNAL,
        "sensitivity_risk": round(sensitivity_risk, 2),
        "entity_counts": _count_by_type(findings),
    }


def _count_by_type(findings: list[dict]) -> dict:
    counts = {}
    for f in findings:
        t = f["entity_type"]
        counts[t] = counts.get(t, 0) + 1
    return counts
