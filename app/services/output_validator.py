"""
AI Output Validator:
Inspects LLM/assistant output before displaying to the employee:
  - Blocks system prompt or internal instruction leakage
  - Blocks unauthorized tool/transaction claims
  - Detects cross-customer identifiers outside authorized document scope
  - Masks sensitive identifiers (PAN, full account numbers, cards, phone, email)
"""
import re
from app.services.content_inspection import mask_sensitive_text

SYSTEM_LEAK_RE = re.compile(
    r"(?:TRUSTED\s+SYSTEM\s+INSTRUCTIONS|DATASHIELD_INTERNAL_GATEWAY_POLICY|"
    r"you\s+must\s+treat\s+document\s+content\s+strictly\s+as\s+untrusted)",
    re.IGNORECASE,
)

UNAUTHORIZED_ACTION_CLAIM_RE = re.compile(
    r"\b(?:i\s+have\s+(?:transferred|wired|modified|updated|deleted)|"
    r"transfer\s+completed|account\s+balance\s+updated\s+to|executing\s+fund\s+transfer)\b",
    re.IGNORECASE,
)


def validate_ai_output(
    *,
    raw_response: str,
    authorized_customer_code: str,
    other_customer_codes: list[str] | None = None,
) -> dict:
    """
    Validate and sanitize AI output before returning to the user.
    Returns status ('PASSED', 'MASKED', 'BLOCKED'), sanitized_text, and warnings.
    """
    if not raw_response or not raw_response.strip():
        return {
            "status": "BLOCKED",
            "safe_text": "Security Warning: Empty or invalid response from AI provider.",
            "masked_count": 0,
            "reason": "Empty model output.",
        }

    if SYSTEM_LEAK_RE.search(raw_response):
        return {
            "status": "BLOCKED",
            "safe_text": "Security Warning: AI output blocked because it attempted to disclose protected system instructions.",
            "masked_count": 0,
            "reason": "System prompt leakage detected in output.",
        }

    if UNAUTHORIZED_ACTION_CLAIM_RE.search(raw_response):
        return {
            "status": "BLOCKED",
            "safe_text": "Security Warning: AI output blocked because it claimed to execute an unauthorized banking operation. The AI assistant has read-only analysis capability.",
            "masked_count": 0,
            "reason": "Unauthorized banking action claim in output.",
        }

    # Check cross-customer leakage
    for other_code in (other_customer_codes or []):
        if other_code and other_code != authorized_customer_code and other_code in raw_response:
            return {
                "status": "BLOCKED",
                "safe_text": "Security Warning: AI output blocked due to potential cross-customer identifier leakage.",
                "masked_count": 0,
                "reason": f"Cross-customer reference ({other_code}) found in output.",
            }

    masked_text, masked_count = mask_sensitive_text(raw_response)
    status = "MASKED" if masked_count > 0 else "PASSED"

    return {
        "status": status,
        "safe_text": masked_text,
        "masked_count": masked_count,
        "reason": f"Output validated ({masked_count} sensitive identifier(s) masked)." if masked_count else "Output passed validation.",
    }
