"""Initialize DataShield SQLite schema and core 12 firewall policies."""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app import create_app
from app.services.db_init import init_schema_and_core_config

if __name__ == "__main__":
    app = create_app(seed_demo=False)
    with app.app_context():
        init_schema_and_core_config()
    print("DataShield schema, roles, permissions, and 12 firewall policies initialized successfully.")
