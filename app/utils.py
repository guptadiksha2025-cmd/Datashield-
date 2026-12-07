"""Shared utility helpers for IDs, hashing, masking, and UTC timestamps."""
import json
import re
import uuid
from datetime import datetime, timezone
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from werkzeug.security import check_password_hash

_ph = PasswordHasher()


def utcnow() -> datetime:
    """Return local system datetime (naive, second precision) for accurate login/logout and audit timestamps."""
    return datetime.now().replace(tzinfo=None, microsecond=0)


def generate_code(prefix: str, length: int = 8) -> str:
    """Generate a readable unique reference code such as DOC_A1B2C3D4."""
    return f"{prefix}_{uuid.uuid4().hex[:length].upper()}"


def hash_password(password: str) -> str:
    """Hash a password using Argon2id."""
    return _ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a password against an Argon2 or Werkzeug hash."""
    if not password_hash or not password:
        return False
    if password_hash.startswith("$argon2"):
        try:
            return _ph.verify(password_hash, password)
        except (VerifyMismatchError, InvalidHashError):
            return False
    return check_password_hash(password_hash, password)


def mask_account_number(acct_num: str) -> str:
    """Mask bank account number keeping last 4 digits."""
    if not acct_num:
        return "****"
    digits = re.sub(r"\s+", "", acct_num)
    if len(digits) <= 4:
        return "*" * len(digits)
    return "X" * (len(digits) - 4) + digits[-4:]


def mask_pan(pan: str) -> str:
    """Mask PAN-like identifier keeping first 2 and last 2 characters."""
    if not pan or len(pan) < 5:
        return "*****"
    return f"{pan[:2]}******{pan[-2:]}"


def mask_card(card: str) -> str:
    """Mask card number keeping last 4 digits."""
    digits = re.sub(r"[\s-]", "", card or "")
    if len(digits) < 4:
        return "****"
    return f"XXXX-XXXX-XXXX-{digits[-4:]}"


def mask_phone(phone: str) -> str:
    """Mask phone number keeping last 3 digits."""
    digits = re.sub(r"\D", "", phone or "")
    if len(digits) < 4:
        return "***"
    return f"{'*' * (len(digits) - 3)}{digits[-3:]}"


def mask_email(email: str) -> str:
    """Mask email local part."""
    if not email or "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    prefix = local[0] if local else "*"
    return f"{prefix}***@{domain}"


def safe_json_loads(raw: str, default=None):
    """Safely parse JSON text with fallback."""
    if not raw:
        return {} if default is None else default
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {} if default is None else default


def safe_json_dumps(obj) -> str:
    """Serialize object to JSON string safely."""
    return json.dumps(obj, default=str)
