"""Central configuration for the DataShield application."""
import os
from datetime import timedelta
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
load_dotenv(os.path.join(BASE_DIR, ".env"))


class Config:
    """Base configuration using environment variables with safe local defaults."""

    BASE_DIR = BASE_DIR
    SECRET_KEY = os.environ.get("SECRET_KEY", "datashield-prototype-dev-secret-key-change-me")

    # Database (Single Source of Truth in instance/datashield.db)
    INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
    DEFAULT_DB_PATH = os.path.join(INSTANCE_DIR, "datashield.db")
    _db_url = os.environ.get("DATABASE_URL", "")
    if _db_url.startswith("sqlite:///") and not os.path.isabs(_db_url.replace("sqlite:///", "")):
        rel = _db_url.replace("sqlite:///", "")
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{os.path.join(BASE_DIR, rel)}"
    elif _db_url:
        SQLALCHEMY_DATABASE_URI = _db_url
    else:
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{DEFAULT_DB_PATH}"

    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"check_same_thread": False, "timeout": 15}
    }

    # Storage directories (outside static/ so nothing is directly served)
    STORAGE_DIR = os.path.join(BASE_DIR, "storage")
    STORAGE_ORIGINALS = os.path.join(STORAGE_DIR, "originals")
    STORAGE_QUARANTINE = os.path.join(STORAGE_DIR, "quarantine")
    STORAGE_PROCESSED = os.path.join(STORAGE_DIR, "processed")
    STORAGE_EXPORTS = os.path.join(STORAGE_DIR, "approved_exports")
    STORAGE_TEMP = os.path.join(STORAGE_DIR, "temporary")

    # Domain Datasets, Honeytokens & DLP Lock Registry
    DATA_DIR = os.path.join(BASE_DIR, "data")
    USER_DATASETS_DIR = os.path.join(DATA_DIR, "user_datasets")
    EMPLOYEES_CSV_PATH = os.path.join(DATA_DIR, "employees.csv")
    HONEYTOKEN_REGISTRY_PATH = os.path.join(DATA_DIR, "honeytokens.json")
    SECURITY_LOCKS_PATH = os.path.join(DATA_DIR, "security_locks.json")
    DOC_REQUESTS_PATH = os.path.join(DATA_DIR, "document_access_requests.json")
    SECURITY_EVENTS_JSONL = os.path.join(DATA_DIR, "security_events.jsonl")
    ALLOWED_EMAIL_DOMAIN = os.environ.get("DATASHIELD_EMAIL_DOMAIN", "@tueh.com").strip().lower()
    DLP_LOCK_SECONDS = int(os.environ.get("DATASHIELD_DLP_LOCK_SECONDS", "300"))
    DOC_CODE_TTL = int(os.environ.get("DATASHIELD_DOC_CODE_TTL", "600"))

    # Log directories
    LOGS_DIR = os.path.join(BASE_DIR, "logs")
    LOG_APP_DIR = os.path.join(LOGS_DIR, "application")
    LOG_SEC_DIR = os.path.join(LOGS_DIR, "security")
    LOG_AUDIT_DIR = os.path.join(LOGS_DIR, "audit")

    # Uploads
    MAX_UPLOAD_SIZE_MB = int(os.environ.get("MAX_UPLOAD_SIZE_MB", "10"))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_SIZE_MB * 1024 * 1024
    ALLOWED_EXTENSIONS = {"pdf", "docx", "xlsx", "csv", "txt", "png", "jpg", "jpeg"}

    # Sessions & Security
    SESSION_TIMEOUT_MINUTES = int(os.environ.get("SESSION_TIMEOUT_MINUTES", "30"))
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=SESSION_TIMEOUT_MINUTES)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # Rate Limiting & Auth Lockout
    RATELIMIT_STORAGE_URI = "memory://"
    RATE_LIMIT_PER_MINUTE = int(os.environ.get("RATE_LIMIT_PER_MINUTE", "60"))
    LOCKOUT_THRESHOLD = int(os.environ.get("LOCKOUT_THRESHOLD", "5"))
    LOCKOUT_MINUTES = int(os.environ.get("LOCKOUT_MINUTES", "15"))

    # Working Hours (24h local prototype configuration)
    WORK_HOURS_START = int(os.environ.get("WORK_HOURS_START", "8"))
    WORK_HOURS_END = int(os.environ.get("WORK_HOURS_END", "20"))

    # LLM / AI Security Gateway
    LLM_API_KEY = os.environ.get("LLM_API_KEY", "").strip()
    LLM_API_BASE = os.environ.get("LLM_API_BASE", "https://api.openai.com/v1").rstrip("/")
    LLM_MODEL = os.environ.get("LLM_MODEL", "gpt-4o-mini").strip()
    LLM_TIMEOUT_SECONDS = int(os.environ.get("LLM_TIMEOUT_SECONDS", "20"))
    LLM_MAX_TOKENS = int(os.environ.get("LLM_MAX_TOKENS", "700"))
    LLM_CLASSIFIER_ENABLED = os.environ.get("LLM_CLASSIFIER_ENABLED", "false").lower() == "true"


class TestingConfig(Config):
    """Testing configuration using isolated temporary SQLite DB and storage."""
    TESTING = True
    WTF_CSRF_ENABLED = False
    RATELIMIT_ENABLED = False
