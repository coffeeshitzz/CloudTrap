"""
test_demo_catalog.py — the browser demo ships a copy of the template catalog and IAM policy.
They must match the backend (regenerate with: python scripts/export_demo_data.py).
"""

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "frontend" / "src" / "demo"


def test_demo_catalog_matches_the_backend():
    sys.path.insert(0, str(REPO / "scripts"))
    from export_demo_data import catalog_payload

    assert json.loads((DEMO / "catalog.json").read_text(encoding="utf-8")) == catalog_payload(), (
        "frontend/src/demo/catalog.json is stale: run `python scripts/export_demo_data.py`"
    )


def test_demo_policy_matches_the_repo_policy():
    assert (DEMO / "policy.json").read_text(encoding="utf-8") == (REPO / "iam_policy.json").read_text(encoding="utf-8")
