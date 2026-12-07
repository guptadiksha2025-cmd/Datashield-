"""Run all 24 real backend security scenarios and print observed outcomes."""
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app import create_app
from app.services.scenario_simulator import SCENARIO_CATALOG, run_scenario

if __name__ == "__main__":
    app = create_app(seed_demo=True)
    results = []
    with app.app_context():
        for sid, *_ in SCENARIO_CATALOG:
            res = run_scenario(sid)
            results.append(res)
            print(f"[Scenario {sid:02d}] {res['title']} -> Observed: {res['observed_decision']} (Expected: {res['expected']})")
    out_path = os.path.join(os.path.dirname(__file__), "..", "logs", "application", "scenario_results.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, default=str)
    print(f"\nSaved scenario outputs to {out_path}")
