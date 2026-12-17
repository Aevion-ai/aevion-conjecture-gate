"""
Aevion Conjecture Gate — Deterministic Fail-Closed Verification Microkernel.
Schema: ovrs.receipt.v0.1 | Vocabulary: PASS | HOLD | FAIL | UNKNOWN
Authority: NONE | Promotion: HOLD (advisory verification receipts; human PI retains authority).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives import serialization
    HAS_ED25519 = True
except Exception:
    HAS_ED25519 = False

SCHEMA_VERSION = "ovrs.receipt.v0.1"
CANONICAL_VERDICTS = ("PASS", "HOLD", "FAIL", "UNKNOWN")
GENESIS_HASH = "0" * 64


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class ReceiptSigner:
    """Ed25519 primary signer with deterministic HMAC-SHA256 fallback."""

    def __init__(self, key_bytes: Optional[bytes] = None, force_hmac: bool = False):
        if HAS_ED25519 and not force_hmac:
            self.mode = "ED25519"
            if key_bytes is None:
                self._priv = Ed25519PrivateKey.generate()
            else:
                self._priv = Ed25519PrivateKey.from_private_bytes(key_bytes[:32])
            self._pub = self._priv.public_key()
            self.public_key_b64 = base64.b64encode(
                self._pub.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
            ).decode("ascii")
        else:
            self.mode = "HMAC-SHA256"
            self._secret = key_bytes or os.urandom(32)
            self.public_key_b64 = base64.b64encode(hashlib.sha256(self._secret).digest()).decode("ascii")

    def sign(self, payload_bytes: bytes) -> str:
        if self.mode == "ED25519":
            sig = self._priv.sign(payload_bytes)
        else:
            sig = hmac.new(self._secret, payload_bytes, hashlib.sha256).digest()
        return base64.b64encode(sig).decode("ascii")

    def verify(self, payload_bytes: bytes, signature_b64: str) -> bool:
        try:
            sig = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        except Exception:
            return False
        if self.mode == "ED25519":
            try:
                self._pub.verify(sig, payload_bytes)
                return True
            except Exception:
                return False
        expected = hmac.new(self._secret, payload_bytes, hashlib.sha256).digest()
        return hmac.compare_digest(expected, sig)


def verify_ed25519_detached(payload_bytes: bytes, signature_b64: str, public_key_b64: str) -> bool:
    if not HAS_ED25519:
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        pub.verify(base64.b64decode(signature_b64), payload_bytes)
        return True
    except Exception:
        return False


@dataclass
class ConjectureRunInput:
    conjecture_id: str
    tool_name: str
    tool_exit_code: int
    primary_positive: Optional[bool]
    negative_control_run: bool
    negative_control_positive: Optional[bool] = None
    claimed_verdict: Optional[str] = None
    input_hashes: Dict[str, str] = field(default_factory=dict)
    tool_binary_sha256: Optional[str] = None
    metrics: Dict[str, Any] = field(default_factory=dict)
    unchecked_items: List[str] = field(default_factory=list)
    notes: str = ""


class ConjectureGate:
    """Fail-closed verification gate for biological conjecture runs (via-align / mgdb / wet-lab)."""

    def __init__(self, signer: Optional[ReceiptSigner] = None, ledger_path: Optional[Path] = None):
        self.signer = signer or ReceiptSigner()
        self.ledger_path = ledger_path
        self.prev_hash = GENESIS_HASH
        if self.ledger_path and self.ledger_path.exists():
            lines = [ln for ln in self.ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if lines:
                last = json.loads(lines[-1])
                self.prev_hash = last["receipt_hash"]

    def evaluate(self, run: ConjectureRunInput) -> Dict[str, Any]:
        t0 = time.perf_counter_ns()
        reasons: List[str] = []
        unchecked = list(run.unchecked_items)

        if not run.conjecture_id or not run.conjecture_id.strip():
            verdict = "UNKNOWN"
            finding = "INCOMPLETE_INPUT"
            reasons.append("MISSING_CONJECTURE_ID")
        elif run.tool_exit_code != 0:
            verdict = "FAIL"
            finding = "TOOL_EXECUTION_ERROR"
            reasons.append(f"NONZERO_TOOL_EXIT_CODE:{run.tool_exit_code}")
            if run.claimed_verdict == "PASS":
                reasons.append("ANTI_LAUNDERING_DOWNGRADE_FROM_PASS")
        elif run.primary_positive is None:
            verdict = "UNKNOWN"
            finding = "UNDETERMINED_PRIMARY_ASSAY"
            reasons.append("PRIMARY_OUTCOME_NULL")
        elif not run.negative_control_run or run.negative_control_positive is None:
            verdict = "HOLD"
            finding = "MISSING_NEGATIVE_CONTROL"
            reasons.append("NEGATIVE_CONTROL_REQUIRED_FOR_PROMOTION")
            if "negative_control" not in unchecked:
                unchecked.append("negative_control")
        elif run.negative_control_positive is True:
            verdict = "FAIL"
            finding = "CONTROL_CONTAMINATION"
            reasons.append("NEGATIVE_CONTROL_FALSE_POSITIVE")
            if run.claimed_verdict == "PASS":
                reasons.append("ANTI_LAUNDERING_DOWNGRADE_CONTROL_FAILED")
        else:
            verdict = "PASS"
            if run.primary_positive is True:
                finding = "POSITIVE_SUPPORT_PREFLIGHT"
                reasons.append("PRIMARY_POSITIVE_AND_CONTROL_CLEAN")
            else:
                finding = "NULL_RESULT_VERIFIED"
                reasons.append("VALIDATED_NULL_OR_NEGATIVE_RESULT")

        elapsed_us = round((time.perf_counter_ns() - t0) / 1000.0, 2)

        body = {
            "schema": SCHEMA_VERSION,
            "issuer": {
                "organization": "Aevion LLC",
                "cage": "15NV7",
                "uei": "JFCXAGHB3QM6",
                "engine": "aevion-conjecture-gate/0.1.0",
            },
            "authority": "NONE",
            "promotion": "HOLD",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "conjecture_id": run.conjecture_id,
            "tool": {
                "name": run.tool_name,
                "exit_code": run.tool_exit_code,
                "binary_sha256": run.tool_binary_sha256 or "UNSPECIFIED",
            },
            "controls": {
                "primary_positive": run.primary_positive,
                "negative_control_run": run.negative_control_run,
                "negative_control_positive": run.negative_control_positive,
            },
            "verdict": verdict,
            "finding_class": finding,
            "reasons": reasons,
            "unchecked_items": unchecked,
            "input_hashes": run.input_hashes,
            "metrics": run.metrics,
            "notes": run.notes,
            "eval_latency_us": elapsed_us,
            "prev_hash": self.prev_hash,
        }

        body_bytes = canonical_json(body)
        receipt_hash = sha256_bytes(body_bytes)
        sig = self.signer.sign(body_bytes)

        receipt = {
            "body": body,
            "receipt_hash": receipt_hash,
            "signature": {
                "algorithm": self.signer.mode,
                "public_key_b64": self.signer.public_key_b64,
                "value_b64": sig,
            },
        }

        self.prev_hash = receipt_hash
        if self.ledger_path is not None:
            self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
            with self.ledger_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(receipt, sort_keys=True) + "\n")

        return receipt


def verify_chain(receipts: List[Dict[str, Any]], signer: Optional[ReceiptSigner] = None) -> Tuple[str, List[str]]:
    if not receipts:
        return "UNKNOWN", ["EMPTY_LEDGER"]
    errors: List[str] = []
    expected_prev = GENESIS_HASH
    for idx, rec in enumerate(receipts):
        if not isinstance(rec, dict) or "body" not in rec or "receipt_hash" not in rec or "signature" not in rec:
            return "UNKNOWN", [f"RECORD_{idx}_MALFORMED_OR_TRUNCATED"]
        body = rec["body"]
        if body.get("verdict") not in CANONICAL_VERDICTS:
            errors.append(f"RECORD_{idx}_NONCANONICAL_VERDICT")
        if body.get("prev_hash") != expected_prev:
            errors.append(f"RECORD_{idx}_CHAIN_LINK_BROKEN")
        body_bytes = canonical_json(body)
        if sha256_bytes(body_bytes) != rec["receipt_hash"]:
            errors.append(f"RECORD_{idx}_PAYLOAD_TAMPERED")
        sig_obj = rec["signature"]
        alg = sig_obj.get("algorithm")
        sig_val = sig_obj.get("value_b64", "")
        pub_b64 = sig_obj.get("public_key_b64", "")
        if signer is not None:
            if not signer.verify(body_bytes, sig_val):
                errors.append(f"RECORD_{idx}_SIGNATURE_INVALID")
        elif alg == "ED25519":
            if not verify_ed25519_detached(body_bytes, sig_val, pub_b64):
                errors.append(f"RECORD_{idx}_ED25519_SIGNATURE_INVALID")
        else:
            errors.append(f"RECORD_{idx}_HMAC_REQUIRES_SIGNER_KEY")
        expected_prev = rec["receipt_hash"]
    return ("PASS", []) if not errors else ("FAIL", errors)


def render_null_result_dossier(receipt: Dict[str, Any]) -> str:
    b = receipt["body"]
    unchecked_md = "\n".join(f"- {u}" for u in b.get("unchecked_items", [])) or "- None declared (computational scope only; wet-lab verification remains separate)."
    reasons_md = "\n".join(f"- `{r}`" for r in b.get("reasons", []))
    hashes_md = "\n".join(f"- `{k}`: `{v}`" for k, v in b.get("input_hashes", {}).items()) or "- None supplied"
    metrics_md = json.dumps(b.get("metrics", {}), indent=2, sort_keys=True)
    return f"""# Conjecture Verification Dossier — {b['conjecture_id']}

- **Schema:** `{b['schema']}`
- **Verdict:** `{b['verdict']}` | **Finding Class:** `{b['finding_class']}`
- **Authority / Promotion:** `authority={b['authority']}`, `promotion={b['promotion']}`
- **Timestamp (UTC):** `{b['timestamp_utc']}`
- **Receipt SHA-256:** `{receipt['receipt_hash']}`
- **Signature ({receipt['signature']['algorithm']}):** `{receipt['signature']['value_b64'][:48]}...`

## Tool & Control Execution
- **Tool:** `{b['tool']['name']}` (exit code `{b['tool']['exit_code']}`, binary SHA-256 `{b['tool']['binary_sha256']}`)
- **Primary Positive:** `{b['controls']['primary_positive']}`
- **Negative Control Run:** `{b['controls']['negative_control_run']}` | **Negative Control Positive:** `{b['controls']['negative_control_positive']}`

## Gate Reasons
{reasons_md}

## Input Artifact Hashes
{hashes_md}

## Metrics
```json
{metrics_md}
```

## Explicitly NOT Checked (Scope Boundary)
{unchecked_md}
"""
