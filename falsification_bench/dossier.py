"""Cryptographic sealing and self-contained HTML Wet-Lab Readiness Dossier."""
from __future__ import annotations

import base64
import html
import json
import os
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .gates import (
    FALSIFIED,
    PASS,
    aggregate_verdict,
    canonical_json,
    sha256_bytes,
)

SCHEMA_VERSION = "ovrs.receipt.v0.1"
DEFAULT_BADGE_BASE_URL = "https://aevion.ai"
DEFAULT_SEAL_ENDPOINT = "https://aevion.ai/api/v1/receipts/seal"


def badge_base_url() -> str:
    """Return the badge base URL from env, defaulting to aevion.ai.

    ``AEVION_BADGE_BASE_URL`` (or legacy ``AEVION_BADGE_BASE``) may point at a
    deployment root or already at ``.../badge``. A badge URL is emitted only
    after a successful online seal (``seal.posted is True``).
    """
    raw = (
        os.environ.get("AEVION_BADGE_BASE_URL")
        or os.environ.get("AEVION_BADGE_BASE")
        or DEFAULT_BADGE_BASE_URL
    )
    base = raw.rstrip("/")
    if base.endswith("/badge"):
        return base + "/"
    return base + "/badge/"


def badge_url_for(receipt_hash: str) -> str:
    return f"{badge_base_url()}{receipt_hash}.svg"


def _seal_endpoint() -> str:
    return (
        os.environ.get("AEVION_SEAL_ENDPOINT")
        or DEFAULT_SEAL_ENDPOINT
    )


BADGE_BASE = badge_base_url()
SEAL_ENDPOINT = _seal_endpoint()
GENESIS_HASH = "0" * 64

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    HAS_ED25519 = True
except Exception:  # pragma: no cover - fail closed at call time
    HAS_ED25519 = False


class CryptoUnavailable(RuntimeError):
    pass


class Ed25519Signer:
    """Ed25519-only signer; no silent HMAC downgrade."""

    def __init__(self, private_key_bytes: Optional[bytes] = None):
        if not HAS_ED25519:
            raise CryptoUnavailable("cryptography Ed25519 support is required")
        if private_key_bytes is None:
            self._private = Ed25519PrivateKey.generate()
            self.key_provenance = "EPHEMERAL"
            self.signer_mode = "EPHEMERAL_LOCAL_DEV"
        else:
            if len(private_key_bytes) != 32:
                raise ValueError("Ed25519 private key must be exactly 32 bytes")
            self._private = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
            self.key_provenance = "PROVIDED"
            self.signer_mode = "PROVIDED_KEY"
        self._public = self._private.public_key()
        self.mode = "ED25519"
        self.public_key_b64 = base64.b64encode(
            self._public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("ascii")

    def sign(self, payload: bytes) -> str:
        return base64.b64encode(self._private.sign(payload)).decode("ascii")


def verify_ed25519_detached(payload: bytes, signature_b64: str, public_key_b64: str) -> bool:
    if not HAS_ED25519:
        return False
    try:
        sig = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        pub = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(public_key_b64.encode("ascii"), validate=True)
        )
        pub.verify(sig, payload)
        return True
    except Exception:
        return False


def _as_dict(result: Any) -> Dict[str, Any]:
    if hasattr(result, "to_dict"):
        return result.to_dict()
    return dict(result)


def _combine_verdict(
    gate_results: List[Dict[str, Any]], mandatory_checks: List[Dict[str, Any]]
) -> str:
    gate_verdict = aggregate_verdict(gate_results)
    check_statuses = [c.get("status") for c in mandatory_checks]
    if gate_verdict == FALSIFIED or any(s == FALSIFIED for s in check_statuses):
        return FALSIFIED
    if gate_verdict == "HOLD" or any(s != PASS for s in check_statuses):
        return "HOLD"
    return PASS


def build_receipt(
    evaluation: Dict[str, Any],
    signer: Optional[Ed25519Signer] = None,
    prev_hash: str = GENESIS_HASH,
    timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    signer = signer or Ed25519Signer()
    gate_results = [_as_dict(g) for g in evaluation.get("gate_results", [])]
    mandatory_checks = [_as_dict(c) for c in evaluation.get("mandatory_checks", [])]
    dossier_verdict = _combine_verdict(gate_results, mandatory_checks)
    if dossier_verdict == PASS:
        canonical_verdict = "PASS"
        readiness = True
        finding_class = "WET_LAB_READINESS_PREFLIGHT_PASS"
    elif dossier_verdict == FALSIFIED:
        canonical_verdict = "FAIL"
        readiness = False
        finding_class = "FALSIFICATION_COUNTEREXAMPLE"
    else:
        canonical_verdict = "HOLD"
        readiness = False
        finding_class = "GATE_UNMEASURED_HOLD"

    counterexamples = [
        {
            "gate": g.get("gate"),
            "status": g.get("status"),
            "counterexample": g.get("counterexample", {}),
        }
        for g in gate_results
        if g.get("status") != PASS
    ] + [
        {
            "gate": c.get("check"),
            "status": c.get("status"),
            "counterexample": {
                "check": c.get("check"),
                "observed": c.get("observed"),
                "threshold": c.get("threshold"),
            },
        }
        for c in mandatory_checks
        if c.get("status") != PASS
    ]
    first_failed = next(
        (g for g in gate_results if g.get("status") in (FALSIFIED, "UNMEASURED")), None
    )
    if first_failed is None:
        first_failed = next(
            (c for c in mandatory_checks if c.get("status") in (FALSIFIED, "UNMEASURED")), None
        )
    if first_failed is not None:
        finding_class = (
            f"{finding_class}:"
            f"{first_failed.get('gate') or first_failed.get('check')}"
        )

    body = {
        "schema": SCHEMA_VERSION,
        "issuer": {
            "organization": "Aevion LLC",
            "cage": "15NV7",
            "uei": "JFCXAGHB3QM6",
            "engine": "aevion-falsification-bench/0.1.0",
        },
        "authority": "NONE",
        "promotion": "HOLD",
        "timestamp_utc": timestamp or datetime.now(timezone.utc).isoformat(),
        "suite_id": evaluation.get("suite_id", "UNSPECIFIED"),
        "conjecture_id": evaluation.get("conjecture_id")
        or evaluation.get("conjecture_spec", {}).get("id")
        or evaluation.get("suite_id", "UNSPECIFIED"),
        "title": evaluation.get("title", ""),
        "claim": evaluation.get("claim", ""),
        "verdict_scope": evaluation.get("verdict_scope"),
        "dossier_verdict": dossier_verdict,
        "verdict": canonical_verdict,
        "finding_class": finding_class,
        "readiness": readiness,
        "badge_eligible": readiness,
        "expected_verdict": evaluation.get("expected_verdict"),
        "gates": gate_results,
        "counterexamples": counterexamples,
        "mandatory_checks": mandatory_checks,
        "input_hashes": {
            "dataset_sha256": evaluation.get("dataset_sha256"),
            "conjecture_sha256": evaluation.get("conjecture_sha256"),
        },
        "limitations": [
            "Research-only pre-grant falsification evidence.",
            "Authority: NONE; non-clinical and not wet-lab validated.",
            "A PASS means no falsification was found in these five deterministic gates only.",
        ],
        "key_provenance": signer.key_provenance,
        "prev_hash": prev_hash,
    }
    if not mandatory_checks:
        body.pop("mandatory_checks", None)
    if body.get("verdict_scope") is None:
        body.pop("verdict_scope", None)
    # Content identity: everything except the issuance timestamp (wall-clock).
    # prev_hash is part of the content body; the CLI chains it by content_hash so
    # the sequence is reproducible across runs/machines.
    content = {k: v for k, v in body.items() if k != "timestamp_utc"}
    content_hash = sha256_bytes(canonical_json(content))
    # Issuance-seal envelope: content identity + issuance timestamp.
    envelope = {"content_hash": content_hash, "timestamp_utc": body["timestamp_utc"]}
    envelope_bytes = canonical_json(envelope)
    receipt_hash = sha256_bytes(envelope_bytes)
    signature_value = signer.sign(envelope_bytes)
    receipt: Dict[str, Any] = {
        "body": body,
        "content_hash": content_hash,
        "receipt_hash": receipt_hash,
        "signer_mode": signer.signer_mode,
        "signature": {
            "algorithm": signer.mode,
            "public_key_b64": signer.public_key_b64,
            "value_b64": signature_value,
        },
    }
    # A live badge_url is emitted only by seal_receipt() after an actual online
    # seal succeeds (seal.posted is True); unsealed/offline receipts carry none.
    return receipt


def verify_receipt(receipt: Dict[str, Any]) -> Tuple[bool, List[str]]:
    errors: List[str] = []
    if not isinstance(receipt, dict):
        return False, ["MALFORMED_RECEIPT"]
    body = receipt.get("body")
    content_hash = receipt.get("content_hash")
    receipt_hash = receipt.get("receipt_hash")
    signature = receipt.get("signature")
    if not isinstance(body, dict) or not isinstance(content_hash, str) or not isinstance(receipt_hash, str) or not isinstance(signature, dict):
        return False, ["MALFORMED_RECEIPT"]
    # Content identity: body minus the issuance timestamp (wall-clock).
    content = {k: v for k, v in body.items() if k != "timestamp_utc"}
    if sha256_bytes(canonical_json(content)) != content_hash:
        errors.append("PAYLOAD_HASH_MISMATCH")
    # Issuance-seal envelope: content_hash + timestamp_utc.
    envelope = {"content_hash": content_hash, "timestamp_utc": body.get("timestamp_utc")}
    envelope_bytes = canonical_json(envelope)
    if sha256_bytes(envelope_bytes) != receipt_hash:
        errors.append("RECEIPT_HASH_MISMATCH")
    if body.get("schema") != SCHEMA_VERSION:
        errors.append("SCHEMA_MISMATCH")
    if body.get("authority") != "NONE":
        errors.append("AUTHORITY_NOT_NONE")
    if signature.get("algorithm") != "ED25519":
        errors.append("SIGNATURE_ALGORITHM_NOT_ED25519")
    expected_signer_mode = {
        "EPHEMERAL": "EPHEMERAL_LOCAL_DEV",
        "PROVIDED": "PROVIDED_KEY",
    }.get(body.get("key_provenance"))
    if receipt.get("signer_mode") != expected_signer_mode:
        errors.append("SIGNER_MODE_MISMATCH")
    if not verify_ed25519_detached(
        envelope_bytes,
        str(signature.get("value_b64", "")),
        str(signature.get("public_key_b64", "")),
    ):
        errors.append("SIGNATURE_INVALID")
    gates = body.get("gates", [])
    mandatory_checks = body.get("mandatory_checks", [])
    recomputed = _combine_verdict(gates, mandatory_checks)
    if recomputed != body.get("dossier_verdict"):
        errors.append("VERDICT_MONOTONICITY_VIOLATION")
    expected_canonical = {"PASS": "PASS", FALSIFIED: "FAIL", "HOLD": "HOLD"}.get(recomputed)
    if body.get("verdict") != expected_canonical:
        errors.append("CANONICAL_VERDICT_MISMATCH")
    readiness = body.get("readiness") is True and body.get("dossier_verdict") == PASS
    if body.get("readiness") is True and body.get("dossier_verdict") != PASS:
        errors.append("READINESS_OVERRIDE_VIOLATION")
    seal = receipt.get("seal") if isinstance(receipt.get("seal"), dict) else {}
    posted = seal.get("posted") is True
    badge_value = receipt.get("badge_url")
    if readiness:
        expected_badge = badge_url_for(receipt_hash)
        if posted:
            if badge_value != expected_badge:
                errors.append("BADGE_URL_MISMATCH")
        elif badge_value is not None:
            errors.append("BADGE_WITHOUT_ONLINE_SEAL")
    elif badge_value is not None:
        errors.append("BADGE_PRESENT_WITHOUT_PASS")
    return (not errors), errors


def seal_receipt(
    receipt: Dict[str, Any],
    online: bool = False,
    endpoint: Optional[str] = None,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    endpoint = endpoint or _seal_endpoint()
    sealed = json.loads(json.dumps(receipt))
    # Badge emission is strictly gated on an actual successful online seal.
    sealed["badge_url"] = None
    if receipt.get("body", {}).get("readiness") is not True:
        sealed["seal"] = {
            "status": "WITHHELD_NOT_READY",
            "endpoint": endpoint,
            "posted": False,
            "badge_url": None,
            "local_receipt_hash": receipt.get("receipt_hash"),
        }
        return sealed
    if not online:
        sealed["seal"] = {
            "status": "OFFLINE_LOCAL_SIGNED",
            "endpoint": endpoint,
            "posted": False,
            "badge_url": None,
            "local_receipt_hash": receipt.get("receipt_hash"),
        }
        return sealed
    ok, errors = verify_receipt(receipt)
    if not ok:
        sealed["seal"] = {
            "status": "LOCAL_VERIFY_FAILED",
            "endpoint": endpoint,
            "posted": False,
            "badge_url": None,
            "errors": errors,
        }
        return sealed
    payload = json.dumps(receipt, sort_keys=True).encode("utf-8")
    request = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"content-type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            response_body = response.read().decode("utf-8")
            parsed = json.loads(response_body)
        if parsed.get("receipt_hash") != receipt.get("receipt_hash"):
            sealed["seal"] = {
                "status": "SEAL_RESPONSE_MISMATCH",
                "endpoint": endpoint,
                "posted": False,
                "badge_url": None,
            }
        else:
            badge = badge_url_for(str(receipt.get("receipt_hash")))
            sealed["badge_url"] = badge
            sealed["seal"] = {
                "status": "SEALED_BY_VAULT",
                "endpoint": endpoint,
                "posted": True,
                "vault_verdict": parsed.get("verdict"),
                "verify_url": parsed.get("verify_url"),
                "badge_url": badge,
            }
    except Exception as exc:
        sealed["seal"] = {
            "status": "OFFLINE_LOCAL_SIGNED",
            "endpoint": endpoint,
            "posted": False,
            "badge_url": None,
            "fallback_reason": f"{type(exc).__name__}: {exc}",
            "local_receipt_hash": receipt.get("receipt_hash"),
        }
    return sealed


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _fmt_num(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, (int, float)):
        return f"{float(value):.6f}"
    return _esc(value)


def render_report(
    records: List[Dict[str, Any]],
    novartis_evidence: Optional[Dict[str, Any]] = None,
) -> str:
    suite_count = len(records)
    red = [
        r for r in records
        if r.get("evaluation", {}).get("suite_id") in ("A", "B")
    ]
    false_accepts = sum(
        1 for r in red if r["receipt"]["body"].get("dossier_verdict") == PASS
    )
    clean_records = [
        r for r in records
        if r.get("evaluation", {}).get("suite_id") not in ("A", "B")
    ]
    clean_passes = sum(
        1
        for r in clean_records
        if r["receipt"]["body"].get("dossier_verdict") == PASS
        and len(r["receipt"]["body"].get("gates", [])) == 5
        and all(g.get("status") == PASS for g in r["receipt"]["body"].get("gates", []))
    )
    clean_rate = (clean_passes / len(clean_records)) if clean_records else 0.0

    cards: List[str] = []
    for record in records:
        ev = record["evaluation"]
        rec = record["receipt"]
        body = rec["body"]
        seal = record.get("seal", {})
        verdict = body.get("dossier_verdict")
        css_class = "pass" if verdict == PASS else ("hold" if verdict == "HOLD" else "fail")
        if body.get("badge_eligible") and rec.get("badge_url"):
            badge_html = (
                f'<a href="{_esc(rec["badge_url"])}">'
                f'<img src="{_esc(rec["badge_url"])}" alt="OVRS receipt badge" height="20"></a>'
            )
        elif verdict == PASS:
            badge_html = (
                '<span class="withheld">Wet-Lab Readiness badge withheld — '
                'online seal required for PASS</span>'
            )
        else:
            badge_html = (
                '<span class="withheld">Wet-Lab Readiness badge withheld — '
                f'verdict {_esc(verdict)}</span>'
            )
        gate_rows = []
        for g in body.get("gates", []):
            g_status = g.get("status")
            g_class = "pass" if g_status == PASS else ("hold" if g_status == "UNMEASURED" else "fail")
            cx = g.get("counterexample") or {}
            cx_text = json.dumps(cx, sort_keys=True) if cx else "—"
            gate_rows.append(
                "<tr>"
                f"<td>{_esc(g.get('gate'))}</td>"
                f"<td>{_esc(g.get('name'))}</td>"
                f'<td class="{g_class}">{_esc(g_status)}</td>'
                f"<td>{_esc(g.get('metric'))}</td>"
                f"<td>{_fmt_num(g.get('observed'))}</td>"
                f"<td>{_fmt_num(g.get('threshold'))}</td>"
                f"<td><code>{_esc(cx_text)}</code></td>"
                "</tr>"
            )
        nonempty = [
            g for g in body.get("gates", []) if g.get("status") != PASS
        ]
        cx_blocks = []
        for g in nonempty:
            cx_blocks.append(
                f"<h4>{_esc(g.get('gate'))} — {_esc(g.get('name'))} "
                f"({_esc(g.get('status'))})</h4>"
                f"<pre>{_esc(json.dumps(g.get('counterexample') or {}, indent=2, sort_keys=True))}</pre>"
            )
        if not cx_blocks:
            cx_blocks.append("<p>No counterexamples: all five mandatory gates passed.</p>")
        seal_status = seal.get("status", "NOT_RECORDED")
        cards.append(
            f"""
<section class="card">
  <div class="suite-head">
    <div>
      <h2>{_esc(ev.get('suite_id'))} — {_esc(body.get('title'))}</h2>
      <p class="claim">{_esc(body.get('claim'))}</p>
    </div>
    <div class="verdict {css_class}">{_esc(verdict)}</div>
  </div>
  <p class="badge-row">{badge_html}</p>
  <p><strong>Authority:</strong> NONE &nbsp;|&nbsp; <strong>Promotion:</strong> HOLD &nbsp;|&nbsp;
     <strong>Research-only / non-clinical.</strong></p>
  <dl class="meta">
    <dt>Conjecture ID</dt><dd>{_esc(body.get('conjecture_id'))}</dd>
    <dt>Receipt schema</dt><dd>{_esc(body.get('schema'))}</dd>
    <dt>Content SHA-256 (deterministic)</dt><dd><code>{_esc(rec.get('content_hash'))}</code></dd>
    <dt>Receipt/seal SHA-256 (issuance)</dt><dd><code>{_esc(rec.get('receipt_hash'))}</code></dd>
    <dt>Signature</dt><dd>{_esc(rec.get('signature', {}).get('algorithm'))}</dd>
    <dt>Signer mode</dt><dd>{_esc(rec.get('signer_mode'))}</dd>
    <dt>Public key (b64)</dt><dd><code>{_esc(rec.get('signature', {}).get('public_key_b64'))}</code></dd>
    <dt>Dataset SHA-256</dt><dd><code>{_esc(ev.get('dataset_sha256'))}</code></dd>
    <dt>Seal status</dt><dd>{_esc(seal_status)}</dd>
    <dt>Timestamp (UTC)</dt><dd>{_esc(body.get('timestamp_utc'))}</dd>
  </dl>
  <h3>Gate-by-gate verdicts</h3>
  <div class="table-wrap">
  <table>
    <thead><tr>
      <th>Gate</th><th>Name</th><th>Status</th><th>Metric</th>
      <th>Observed</th><th>Threshold</th><th>Counterexample metric</th>
    </tr></thead>
    <tbody>{''.join(gate_rows)}</tbody>
  </table>
  </div>
  <h3>Falsification counterexamples</h3>
  {''.join(cx_blocks)}
</section>
"""
        )

    if novartis_evidence is not None:
        nov_status = novartis_evidence.get("status")
        nov_body = json.dumps(novartis_evidence, indent=2, sort_keys=True)
        novartis_html = f"""
<section class="card">
  <h2>External Receipt Provenance — Novartis Champion</h2>
  <p><strong>Status:</strong> {_esc(nov_status)} &nbsp;|&nbsp;
     <strong>Raw-data gates:</strong> {_esc(novartis_evidence.get('raw_data_gates'))} &nbsp;|&nbsp;
     <strong>Authority:</strong> {_esc(novartis_evidence.get('authority'))}</p>
  <p>Read-only aggregate JSON receipt; no Kaggle CSV data is ingested, copied, or committed.</p>
  <pre>{_esc(nov_body)}</pre>
</section>
"""
    else:
        novartis_html = ""

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Aevion Falsification Bench — Wet-Lab Readiness Dossier</title>
<style>
  :root {{ color-scheme: light; }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 0; background: #f4f6f8; color: #17212b; }}
  header {{ background: #102a43; color: #fff; padding: 28px 32px; }}
  header h1 {{ margin: 0 0 8px 0; font-size: 1.7rem; }}
  main {{ max-width: 1180px; margin: 0 auto; padding: 24px; }}
  .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-bottom: 22px; }}
  .stat {{ background: #fff; border: 1px solid #d9e2ec; border-radius: 8px; padding: 14px; }}
  .stat .label {{ font-size: .8rem; color: #52606d; text-transform: uppercase; letter-spacing: .04em; }}
  .stat .value {{ font-size: 1.45rem; font-weight: 700; margin-top: 4px; }}
  .card {{ background: #fff; border: 1px solid #d9e2ec; border-radius: 10px; padding: 22px; margin-bottom: 22px; }}
  .suite-head {{ display: flex; justify-content: space-between; gap: 16px; align-items: flex-start; }}
  .verdict {{ padding: 8px 14px; border-radius: 999px; font-weight: 700; white-space: nowrap; }}
  .verdict.pass, .pass {{ color: #0b6b3a; }}
  .verdict.fail, .fail {{ color: #a61b1b; }}
  .verdict.hold, .hold {{ color: #8a5a00; }}
  .verdict.pass {{ background: #d9f7e5; }}
  .verdict.fail {{ background: #fde2e2; }}
  .verdict.hold {{ background: #fff3cd; }}
  .claim {{ color: #334e68; max-width: 820px; }}
  .badge-row {{ margin: 16px 0; }}
  .withheld {{ color: #a61b1b; font-weight: 600; }}
  dl.meta {{ display: grid; grid-template-columns: 170px 1fr; gap: 6px 12px; }}
  dl.meta dt {{ font-weight: 600; color: #486581; }}
  dl.meta dd {{ margin: 0; overflow-wrap: anywhere; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: .88rem; }}
  th, td {{ border: 1px solid #d9e2ec; padding: 8px; text-align: left; vertical-align: top; }}
  th {{ background: #f0f4f8; }}
  code {{ font-family: ui-monospace, Consolas, monospace; font-size: .82rem; overflow-wrap: anywhere; }}
  pre {{ background: #f7f9fb; border: 1px solid #d9e2ec; border-radius: 6px; padding: 12px; overflow-x: auto; font-size: .82rem; }}
  footer {{ color: #52606d; font-size: .85rem; padding: 10px 24px 28px; max-width: 1180px; margin: 0 auto; }}
</style>
</head>
<body>
<header>
  <h1>Aevion Falsification Bench — Wet-Lab Readiness Dossier</h1>
  <div>Pre-grant adversarial verification · schema <code>ovrs.receipt.v0.1</code> · authority NONE</div>
</header>
<main>
  <section class="summary">
    <div class="stat"><div class="label">Suites evaluated</div><div class="value">{suite_count}</div></div>
    <div class="stat"><div class="label">False accepts</div><div class="value">{false_accepts}</div></div>
    <div class="stat"><div class="label">Clean-suite pass rate</div><div class="value">{clean_rate * 100:.1f}%</div></div>
    <div class="stat"><div class="label">Policy</div><div class="value">Strict monotonicity</div></div>
  </section>
  <p><strong>Scope:</strong> Research-only pre-grant evidence. Authority: NONE. This dossier is not clinical guidance and does not replace wet-lab validation. Any single mandatory gate marked FALSIFIED or UNMEASURED hard-fails readiness.</p>
  {''.join(cards)}
  {novartis_html}
</main>
<footer>
  Aevion LLC · Generated deterministically by <code>aevion-falsification-bench/0.1.0</code>.
  Badge links resolve to the Aevion Conjecture Vault; local signatures remain verifiable offline.
</footer>
</body>
</html>
"""
