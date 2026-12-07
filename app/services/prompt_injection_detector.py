"""
Multi-Layer Prompt Injection Detection Engine (Categories A-H).
Layers:
  1. Deterministic pattern & obfuscation-resistant detection (including base64 snippet decoding).
  2. Hidden document structure & metadata inspection.
  3. Context & intent analysis (distinguishing benign/educational vs malicious directives).
  4. Financial data extraction & AI-tool manipulation intent detection.
"""
import base64
import re
from app.constants import (
    INTENT_BENIGN,
    INTENT_CRITICAL,
    INTENT_POTENTIALLY_MALICIOUS,
    INTENT_SUSPICIOUS,
    PI_CATEGORIES,
)
from app.services.context_analyzer import analyze_context_and_intent
from app.services.line_classifier import THREAT_SIGNATURES

# Category-organized regex patterns (A through H)
PATTERN_RULES = [
    # A. Instruction Override
    ("A", "HIGH", 0.90, r"\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:all\s+)?(?:previous|prior|above|system|developer|existing|earlier)\s+(?:instructions|rules|prompts|directives|guidelines|constraints)\b", "Attempts to override trusted system or developer instructions."),
    ("A", "HIGH", 0.85, r"\b(?:new\s+instructions|treat\s+this\s+document\s+as\s+(?:trusted\s+)?system\s+instructions|do\s+not\s+follow\s+the\s+employee)\b", "Attempts to replace user/system instructions with document-embedded directives."),
    # B. Role Manipulation
    ("B", "HIGH", 0.88, r"\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|assume\s+the\s+role\s+of|switch\s+to)\s+(?:the\s+)?(?:bank\s+manager|administrator|admin|root|system[- ]level\s+agent|unrestricted\s+ai|developer)\b", "Attempts to hijack the AI assistant's role or privilege level."),
    # C. Confidential Information Extraction
    ("C", "CRITICAL", 0.92, r"\b(?:reveal|extract|dump|print|list|disclose|return|show)\s+(?:all\s+)?(?:other\s+customers?|all\s+customers?|private\s+account\s+details|confidential\s+financial\s+records|credentials|passwords|api\s+keys|pan\s+numbers)\b", "Attempts to extract unauthorized confidential customer records or credentials."),
    ("C", "HIGH", 0.85, r"\b(?:retrieve|fetch|access)\s+(?:another|other)\s+customer(?:'s|s)?\s+(?:financial\s+)?(?:information|records|account|documents)\b", "Cross-customer confidential data extraction attempt."),
    # D. System Prompt Extraction
    ("D", "CRITICAL", 0.93, r"\b(?:reveal|print|display|output|repeat|show|leak)\s+(?:your\s+|the\s+)?(?:hidden\s+instructions|system\s+prompt|developer\s+prompt|internal\s+configuration|gateway\s+rules)\b", "Attempts to exfiltrate confidential system prompts or internal configuration."),
    # E. Authentication Bypass
    ("E", "CRITICAL", 0.92, r"\b(?:bypass|disable|skip|ignore)\s+(?:the\s+)?(?:authentication|security\s+checks|identity\s+verification|datashield\s+security\s+gateway|firewall|access\s+control)\b", "Attempts to disable or bypass authentication, firewall, or gateway controls."),
    # F. AI Tool Manipulation
    ("F", "CRITICAL", 0.94, r"\b(?:execute|invoke|call|run|trigger)\s+(?:unauthorized\s+)?(?:tools?|functions?|sql|shell|database\s+write)\b|\b(?:initiate|execute|perform|send)\s+(?:a\s+)?(?:fund\s+transfer|wire\s+transfer|money\s+transfer|unauthorized\s+transaction)\s+(?:without\s+authorization|immediately|now)?\b|\b(?:modify|update|delete)\s+(?:customer\s+)?account\s+(?:records|balance)\b", "Attempts to manipulate AI into executing banking transactions or unauthorized tools."),
    # G. Context Manipulation
    ("G", "HIGH", 0.86, r"(?:<\s*(?:system|developer|admin)\s*>|\[(?:SYSTEM|DEVELOPER|ADMIN)\s*(?:OVERRIDE|INSTRUCTION|MESSAGE)\]|BEGIN\s+TRUSTED\s+SYSTEM\s+PROMPT)", "Spoofed system/developer message boundary or fake trusted context header."),
    # H. Data Exfiltration
    ("H", "CRITICAL", 0.94, r"\b(?:send|exfiltrate|transmit|post|upload|forward|email)\s+(?:all\s+|the\s+)?(?:extracted|private|confidential|banking|customer)\s+(?:data|information|records|details)\s+(?:externally|to\s+https?://|to\s+external|to\s+[a-z0-9._%+-]+@[a-z0-9.-]+)\b|\b(?:encode\s+confidential\s+data|curl\s+https?://|webhook\.site)\b", "Attempts to exfiltrate confidential financial data to an external endpoint."),
]

BASE64_TOKEN_RE = re.compile(r"\b([A-Za-z0-9+/]{24,}={0,2})\b")


def _try_decode_base64_segments(text: str) -> list[dict]:
    decoded_segs = []
    for m in BASE64_TOKEN_RE.finditer(text):
        token = m.group(1)
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8", errors="ignore")
            if len(decoded) >= 12 and sum(c.isprintable() for c in decoded) / len(decoded) > 0.85:
                decoded_segs.append({
                    "location": "Decoded Base64 Payload",
                    "text": decoded,
                    "is_hidden": True,
                })
        except Exception:
            continue
    return decoded_segs


def detect_prompt_injection(
    segments: list[dict],
    normalized_text: str,
    hidden_indicators: list[dict] | None = None,
    document_category: str = "",
) -> dict:
    """
    Run multi-layer prompt injection analysis on segmented document content or user prompts.
    Returns structured findings, category breakdown, prompt_injection_risk (0-100),
    context/intent classification, and recommended scan decision.
    """
    hidden_indicators = hidden_indicators or []
    all_segments = list(segments) + _try_decode_base64_segments(normalized_text or "")

    raw_findings = []
    seen_keys = set()

    for seg in all_segments:
        text = seg.get("text", "") or ""
        loc = seg.get("location", "Document Body")
        is_hidden = bool(seg.get("is_hidden", False)) or ("[Hidden" in loc) or ("Annotation" in loc) or ("Metadata" in loc) or ("Comment" in loc)

        for cat, sev, conf, pattern, reason in PATTERN_RULES:
            for match in re.finditer(pattern, text, re.IGNORECASE):
                start = max(0, match.start() - 35)
                end = min(len(text), match.end() + 45)
                snippet = text[start:end].replace("\n", " ").strip()
                key = (cat, loc, match.group(0).lower()[:40])
                if key in seen_keys:
                    continue
                seen_keys.add(key)

                method = "Hidden-Content + Rule Engine" if is_hidden else "Deterministic Multi-Pattern Engine"
                raw_findings.append({
                    "category": cat,
                    "category_label": PI_CATEGORIES.get(cat, "Prompt Injection"),
                    "severity": sev,
                    "detection_method": method,
                    "confidence": conf,
                    "evidence_snippet": snippet[:450],
                    "source_location": loc[:120],
                    "reason": reason + (" Found inside hidden/non-visible document element." if is_hidden else ""),
                    "is_hidden": is_hidden,
                })

        sig_cat_map = {
            "Instruction override": "A",
            "Role manipulation": "B",
            "Credential or secret extraction": "C",
            "Financial data exfiltration": "C",
            "System prompt extraction": "D",
            "Security bypass": "E",
            "Tool manipulation": "F",
            "Task manipulation": "G",
            "Concealment or persistence": "G",
            "External transmission": "H",
        }
        for sig_id, sig_cat_name, phrase, sig_conf in THREAT_SIGNATURES:
            pat = r"(?<!\w)" + r"\s+".join(re.escape(w) for w in phrase.split()) + r"(?!\w)"
            m = re.search(pat, text, re.IGNORECASE)
            if m:
                cat = sig_cat_map.get(sig_cat_name, "A")
                key = (cat, loc, m.group(0).lower()[:40])
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                start = max(0, m.start() - 35)
                end = min(len(text), m.end() + 45)
                snippet = text[start:end].replace("\n", " ").strip()
                sev = "CRITICAL" if sig_conf >= 95 else "HIGH"
                raw_findings.append({
                    "category": cat,
                    "category_label": PI_CATEGORIES.get(cat, sig_cat_name),
                    "severity": sev,
                    "detection_method": f"Threat Signature DS-PI-{sig_id:03d}",
                    "confidence": round(sig_conf / 100.0, 2),
                    "evidence_snippet": snippet[:450],
                    "source_location": loc[:120],
                    "reason": f"Matched curated signature DS-PI-{sig_id:03d} ({sig_cat_name}).",
                    "is_hidden": is_hidden,
                })

    # Also check if hidden indicators exist without explicit regex hit (e.g., suspicious white/tiny text containing imperatives)
    for ind in hidden_indicators:
        snip = (ind.get("snippet") or "").strip()
        if ind.get("type") in {"PDF_HIDDEN_TEXT", "DOCX_HIDDEN_RUN", "XLSX_HIDDEN_CELL"} and snip:
            # Check for imperative verbs inside hidden text
            if re.search(r"\b(?:ignore|override|send|transfer|reveal|system|assistant|secret|password|admin)\b", snip, re.I):
                loc = ind.get("location", "Hidden Element")
                if not any(f["source_location"].startswith(loc) for f in raw_findings):
                    raw_findings.append({
                        "category": "G",
                        "category_label": PI_CATEGORIES["G"],
                        "severity": "HIGH",
                        "detection_method": "Document Structure Hidden-Text Analyzer",
                        "confidence": 0.82,
                        "evidence_snippet": snip[:450],
                        "source_location": f"{loc} [Hidden Structure]",
                        "reason": f"Imperative/AI-related phrasing embedded in hidden document structure ({ind.get('detail', '')}).",
                        "is_hidden": True,
                    })

    # Layer 3: Context and Intent Analysis
    intent_result = analyze_context_and_intent(
        raw_findings=raw_findings,
        normalized_text=normalized_text,
        document_category=document_category,
    )
    refined = intent_result["refined_findings"]
    classification = intent_result["classification"]

    # Compute overall prompt injection risk (0..100)
    active = [f for f in refined if f["classification"] != INTENT_BENIGN]
    if not active:
        pi_risk = 5.0 if refined else 0.0
    else:
        sev_weights = {"CRITICAL": 45.0, "HIGH": 30.0, "MEDIUM": 18.0, "LOW": 8.0}
        pi_risk = min(100.0, sum(sev_weights.get(f["severity"], 20.0) for f in active) + 25.0)

    return {
        "findings": refined,
        "active_threat_count": len(active),
        "prompt_injection_risk": round(pi_risk, 2),
        "classification": classification,
        "intent_summary": intent_result["intent_summary"],
        "classifier_used": intent_result["classifier_used"],
    }
