"""Shared pytest fixtures using isolated temporary SQLite database and storage."""
import os
import shutil
import tempfile
import pytest
from app import create_app
from app.config import TestingConfig
from app.services.db_init import seed_synthetic_demo_data


@pytest.fixture()
def app():
    tmp_dir = tempfile.mkdtemp(prefix="datashield_test_")

    class IsolatedConfig(TestingConfig):
        BASE_DIR = tmp_dir
        INSTANCE_DIR = os.path.join(tmp_dir, "instance")
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{os.path.join(tmp_dir, 'instance', 'test.db')}"
        STORAGE_DIR = os.path.join(tmp_dir, "storage")
        STORAGE_ORIGINALS = os.path.join(STORAGE_DIR, "originals")
        STORAGE_QUARANTINE = os.path.join(STORAGE_DIR, "quarantine")
        STORAGE_PROCESSED = os.path.join(STORAGE_DIR, "processed")
        STORAGE_EXPORTS = os.path.join(STORAGE_DIR, "approved_exports")
        STORAGE_TEMP = os.path.join(STORAGE_DIR, "temporary")
        LOGS_DIR = os.path.join(tmp_dir, "logs")
        LOG_APP_DIR = os.path.join(LOGS_DIR, "application")
        LOG_SEC_DIR = os.path.join(LOGS_DIR, "security")
        LOG_AUDIT_DIR = os.path.join(LOGS_DIR, "audit")

    flask_app = create_app(config_class=IsolatedConfig, seed_demo=False)
    with flask_app.app_context():
        seed_synthetic_demo_data(seed_documents=True)

    yield flask_app

    shutil.rmtree(tmp_dir, ignore_errors=True)


@pytest.fixture()
def client(app):
    return app.test_client()
