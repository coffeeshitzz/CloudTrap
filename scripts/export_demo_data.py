"""
Export the backend's template catalog and the recommended IAM policy for the browser demo.

The in-browser demo (frontend/src/demo) cannot call the Python backend, so it ships a copy of the
catalog. Run this after changing backend/app/templates/catalog.py or iam_policy.json:

    python scripts/export_demo_data.py

A backend test (tests/test_demo_catalog.py) fails if the exported files are stale.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.templates.catalog import CATALOGS, CLASSIFICATIONS, ENVIRONMENTS  # noqa: E402

OUT = ROOT / "frontend" / "src" / "demo"
OUT.mkdir(parents=True, exist_ok=True)


def catalog_payload() -> dict:
    return {svc: {**cat, "classifications": CLASSIFICATIONS, "environments": ENVIRONMENTS} for svc, cat in CATALOGS.items()}


if __name__ == "__main__":
    (OUT / "catalog.json").write_text(json.dumps(catalog_payload(), indent=2) + "\n", encoding="utf-8")
    (OUT / "policy.json").write_text((ROOT / "iam_policy.json").read_text(encoding="utf-8"), encoding="utf-8")
    print("exported catalog.json and policy.json to", OUT)
