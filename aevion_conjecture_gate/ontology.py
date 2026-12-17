"""
Aevion LLC Two-Ontology Context Graph
Implements:
  1. Business Ontology (Nouns: Products, Grants, Competitions, Compute)
  2. Coordination Ontology (Decisions, Commitments, Owners, Deadlines, Verification Gates)
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

AEVION_ONTOLOGY: Dict[str, Any] = {
    "schema": "aevion.context_graph.v0.1",
    "organization": {"name": "Aevion LLC", "cage": "15NV7", "uei": "JFCXAGHB3QM6"},
    "business_ontology": {
        "products": [
            {
                "id": "prod:conjecture-gate",
                "name": "aevion-conjecture-gate",
                "repo": "https://github.com/S-Leishman/aevion-conjecture-gate",
                "distribution": ["GitHub", "Claude Code Marketplace", "Stdio MCP", "CLI"],
                "pricing": ["$0 OSS", "$19/mo Lab Vault", "$149 Grant-Pack", "$15 Credit Pack"],
            },
            {
                "id": "prod:conjecture-vault",
                "name": "aevion-conjecture-vault",
                "url": "https://aevion-conjecture-vault.scott-e-leishman.workers.dev",
                "runtime": "Cloudflare Workers",
            },
            {
                "id": "prod:receipt-gate",
                "name": "aevion-receipt-gate",
                "deliverable": "Aevion_Receipt_Gate_Product_Studio.ipynb",
                "runtime": "Python / LiteLLM / GitHub Actions",
            },
        ],
        "competitions": [
            {
                "id": "comp:novartis-bcp",
                "name": "Novartis - Breast Cancer Progression Prediction",
                "platform": "Kaggle",
                "slug": "novartis-breastcancer",
                "reward_usd": 50000,
                "deadline_utc": "2027-03-18T23:59:00Z",
                "status": "ENTERED",
            },
            {
                "id": "comp:codegeist-2026",
                "name": "Codegeist 2026",
                "deadline_utc": "2026-12-22T20:00:00Z",
                "status": "ACTIVE",
            },
        ],
        "grants": [
            {
                "id": "grant:navy-nv010",
                "name": "Navy SBIR DON27BZ02-NV010",
                "deadline_utc": "2027-01-06T17:00:00Z",
                "gate_status": "74/74 PASS (HOLD_PENDING_OWNER_CONFIRMATIONS)",
            },
            {
                "id": "grant:ussf-rmf",
                "name": "USSF RMF ATO Prototype / ONIX OTA",
                "deadline_utc": "2027-01-15T19:00:00Z",
                "status": "ACTIVE",
            },
        ],
    },
    "coordination_ontology": {
        "owners": [{"id": "owner:scott", "name": "Scott Leishman", "role": "Founder / Sole Authority"}],
        "decisions": [
            {
                "id": "dec:solo-open-ecosystem",
                "about": "prod:conjecture-gate",
                "owner": "owner:scott",
                "choice": "Zero-employee open-core + MCP distribution + university P-card pricing under $500",
            },
            {
                "id": "dec:claude-conjectures-picks-and-shovels",
                "about": "prod:conjecture-vault",
                "owner": "owner:scott",
                "choice": "Sell signed pre-flight & 6-month null-result receipts to 270 funded labs instead of applying directly as ineligible for-profit",
            },
        ],
        "commitments": [
            {
                "id": "cmt:stripe-webhook-live",
                "owner": "owner:scott",
                "target": "prod:conjecture-vault",
                "action": "Attach 3 Stripe Payment Links ($19/mo, $149, $15) + STRIPE_WEBHOOK_SECRET",
                "due": "2026-12-20",
                "status": "OPEN",
            },
            {
                "id": "cmt:nv010-signoff",
                "owner": "owner:scott",
                "target": "grant:navy-nv010",
                "action": "Complete 13-item NV010_OWNER_SIGNOFF_CHECKLIST.md before DSIP upload",
                "due": "2027-01-04",
                "status": "HOLD",
            },
            {
                "id": "cmt:novartis-baseline-cv",
                "owner": "owner:scott",
                "target": "comp:novartis-bcp",
                "action": "Train verified 5-fold survival ranking baseline & beat 0.71 public LB",
                "due": "2026-12-24",
                "status": "IN_PROGRESS",
            },
        ],
    },
}


def export_ontology(path: Path) -> Path:
    path.write_text(json.dumps(AEVION_ONTOLOGY, indent=2) + "\n", encoding="utf-8")
    return path
