"""Idempotently seed synthetic demonstration customers, employees, accounts, and sample documents."""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app import create_app
from app.services.db_init import seed_synthetic_demo_data

if __name__ == "__main__":
    app = create_app(seed_demo=False)
    with app.app_context():
        seed_synthetic_demo_data(seed_documents=True)
    print("Synthetic demonstration data seeded idempotently.")
