# Aevion Conjecture Gate (`aevion-conjecture-gate` v0.1.0)

Open-core fail-closed verification receipts, `anthropics/via-align` wrapper, Claude Code Marketplace plugin, and Cloudflare Worker Vault + Stripe P-card billing engine for **Claude Conjectures** labs and 6-month open-science / null-result reporting.

## Live Verification Vault
- Standard & Pricing: `https://aevion-conjecture-vault.scott-e-leishman.workers.dev/api/v1/standard`
- Seal Receipt: `POST https://aevion-conjecture-vault.scott-e-leishman.workers.dev/api/v1/receipts/seal`

## Install in Claude Code
```text
/plugin marketplace add S-Leishman/aevion-conjecture-gate
/plugin install aevion-conjecture-gate@aevion-life-sciences
```

## Quick Start (Python CLI & MCP)
```bash
pip install -e ".[crypto]"
aevion-conjecture-gate verify --conjecture-id CC-FRIDGE-001 --primary-positive false --neg-control-run --neg-control-positive false --ledger ledger.jsonl
aevion-conjecture-gate check-chain ledger.jsonl
aevion-conjecture-gate dossier ledger.jsonl
```

## Testing & CI
```bash
pytest -q                              # 33 smoke tests: core verdict matrix, anti-laundering downgrades, Ed25519/HMAC signing, receipt-chain tamper/link detection, dossier, canonical JSON, via-align reference dry-run, CLI exit codes, MCP tools, ontology
node --test worker/test/worker.test.js  # 4 worker tests: standard, badge, seal (ok/tampered/missing), HMAC-signed webhook (401 bad / 200 good)
```

CI (`.github/workflows/ci.yml`) runs both on push/PR to `main`. These smoke tests substantiate the fail-closed matrix, receipt-chain integrity, and the worker HTTP/HMAC surface; they are not a substitute for independent non-author replay of a sealed run.
