"""Smoke tests for the aevion-conjecture-gate fail-closed core (ovrs.receipt.v0.1).

Covers the verdict matrix, anti-laundering downgrades, Ed25519/HMAC signing,
chain integrity (tamper / broken link / malformed), the null-result dossier,
canonical JSON, and the via-align reference dry-run wrapper.
"""
import copy

import pytest

import aevion_conjecture_gate.core as core
from aevion_conjecture_gate.core import (
    ConjectureGate,
    ConjectureRunInput,
    ReceiptSigner,
    canonical_json,
    render_null_result_dossier,
    verify_chain,
    verify_ed25519_detached,
)
from aevion_conjecture_gate.via_align_runner import run_via_align_with_receipt


def gate(tmp_path):
    return ConjectureGate(ledger_path=tmp_path / "ledger.jsonl")


def run(**kw):
    base = dict(
        conjecture_id="c1",
        tool_name="test-tool",
        tool_exit_code=0,
        primary_positive=True,
        negative_control_run=True,
        negative_control_positive=False,
    )
    base.update(kw)
    return ConjectureRunInput(**base)


# ---- verdict matrix (fail-closed) ----
def test_pass_positive_support(tmp_path):
    rec = gate(tmp_path).evaluate(run())
    assert rec["body"]["verdict"] == "PASS"
    assert rec["body"]["finding_class"] == "POSITIVE_SUPPORT_PREFLIGHT"


def test_pass_null_result_verified(tmp_path):
    rec = gate(tmp_path).evaluate(run(primary_positive=False))
    assert rec["body"]["verdict"] == "PASS"
    assert rec["body"]["finding_class"] == "NULL_RESULT_VERIFIED"


def test_unknown_missing_conjecture_id(tmp_path):
    rec = gate(tmp_path).evaluate(run(conjecture_id="   "))
    assert rec["body"]["verdict"] == "UNKNOWN"
    assert rec["body"]["finding_class"] == "INCOMPLETE_INPUT"


def test_fail_nonzero_tool_exit(tmp_path):
    rec = gate(tmp_path).evaluate(run(tool_exit_code=3))
    assert rec["body"]["verdict"] == "FAIL"
    assert rec["body"]["finding_class"] == "TOOL_EXECUTION_ERROR"


def test_unknown_null_primary(tmp_path):
    rec = gate(tmp_path).evaluate(run(primary_positive=None))
    assert rec["body"]["verdict"] == "UNKNOWN"
    assert rec["body"]["finding_class"] == "UNDETERMINED_PRIMARY_ASSAY"


def test_hold_missing_negative_control(tmp_path):
    rec = gate(tmp_path).evaluate(run(negative_control_run=False))
    assert rec["body"]["verdict"] == "HOLD"
    assert rec["body"]["finding_class"] == "MISSING_NEGATIVE_CONTROL"
    assert "negative_control" in rec["body"]["unchecked_items"]


def test_hold_negative_control_not_reported(tmp_path):
    rec = gate(tmp_path).evaluate(run(negative_control_run=True, negative_control_positive=None))
    assert rec["body"]["verdict"] == "HOLD"
    assert rec["body"]["finding_class"] == "MISSING_NEGATIVE_CONTROL"


def test_fail_control_contaminated(tmp_path):
    rec = gate(tmp_path).evaluate(run(negative_control_positive=True))
    assert rec["body"]["verdict"] == "FAIL"
    assert rec["body"]["finding_class"] == "CONTROL_CONTAMINATION"


# ---- anti-laundering (claimed PASS must not survive a fail-closed downgrade) ----
def test_anti_laundering_downgrade_nonzero_exit(tmp_path):
    rec = gate(tmp_path).evaluate(run(tool_exit_code=1, claimed_verdict="PASS"))
    assert rec["body"]["verdict"] == "FAIL"
    assert "ANTI_LAUNDERING_DOWNGRADE_FROM_PASS" in rec["body"]["reasons"]


def test_anti_laundering_downgrade_contaminated(tmp_path):
    rec = gate(tmp_path).evaluate(run(negative_control_positive=True, claimed_verdict="PASS"))
    assert rec["body"]["verdict"] == "FAIL"
    assert "ANTI_LAUNDERING_DOWNGRADE_CONTROL_FAILED" in rec["body"]["reasons"]


# ---- signing + chain ----
def test_ed25519_roundtrip():
    if not core.HAS_ED25519:
        pytest.skip("cryptography not installed")
    s = ReceiptSigner()
    assert s.mode == "ED25519"
    payload = b"receipt-payload"
    sig = s.sign(payload)
    assert s.verify(payload, sig)
    assert not s.verify(b"tampered", sig)
    assert verify_ed25519_detached(payload, sig, s.public_key_b64)
    assert not verify_ed25519_detached(b"tampered", sig, s.public_key_b64)


def test_hmac_fallback_roundtrip():
    s = ReceiptSigner(force_hmac=True)
    assert s.mode == "HMAC-SHA256"
    sig = s.sign(b"payload")
    assert s.verify(b"payload", sig)
    assert not s.verify(b"other", sig)


def test_chain_valid_and_tamper_detected(tmp_path):
    g = gate(tmp_path)
    r1 = g.evaluate(run(conjecture_id="c1"))
    r2 = g.evaluate(run(conjecture_id="c2"))
    assert verify_chain([r1, r2])[0] == "PASS"

    tampered = copy.deepcopy(r2)
    tampered["body"]["metrics"]["injected"] = True
    verdict, errors = verify_chain([r1, tampered])
    assert verdict == "FAIL"
    assert any("PAYLOAD_TAMPERED" in e for e in errors)

    broken = copy.deepcopy(r2)
    broken["body"]["prev_hash"] = "0" * 64
    verdict, errors = verify_chain([r1, broken])
    assert verdict == "FAIL"
    assert any("CHAIN_LINK_BROKEN" in e for e in errors)


def test_chain_empty_and_malformed():
    assert verify_chain([]) == ("UNKNOWN", ["EMPTY_LEDGER"])
    verdict, errors = verify_chain([{"receipt_hash": "x"}])
    assert verdict == "UNKNOWN"
    assert any("MALFORMED_OR_TRUNCATED" in e for e in errors)


def test_dossier_renders(tmp_path):
    rec = gate(tmp_path).evaluate(run(conjecture_id="dossier-test"))
    md = render_null_result_dossier(rec)
    assert "dossier-test" in md
    assert "PASS" in md
    assert "Scope Boundary" in md


def test_canonical_json_sorted_and_compact():
    assert canonical_json({"b": 1, "a": 2}) == b'{"a":2,"b":1}'


# ---- via-align reference dry-run wrapper (fail-closed, no C++ binary needed) ----
def _write(p, text):
    p.write_text(text, encoding="utf-8")


def test_via_align_reference_pass(tmp_path):
    q, t, n = tmp_path / "q.txt", tmp_path / "t.txt", tmp_path / "n.txt"
    _write(q, "A\nB\nC\n")
    _write(t, "A\nB\nC\nD\n")
    _write(n, "X\nY\nZ\n")
    rec = run_via_align_with_receipt("via-pass", q, t, n, gate=gate(tmp_path), mode="reference")
    assert rec["body"]["verdict"] == "PASS"
    assert rec["body"]["finding_class"] == "POSITIVE_SUPPORT_PREFLIGHT"


def test_via_align_reference_hold_without_negative_control(tmp_path):
    q, t = tmp_path / "q.txt", tmp_path / "t.txt"
    _write(q, "A\nB\nC\n")
    _write(t, "A\nB\nC\nD\n")
    rec = run_via_align_with_receipt("via-hold", q, t, None, gate=gate(tmp_path), mode="reference")
    assert rec["body"]["verdict"] == "HOLD"
    assert rec["body"]["finding_class"] == "MISSING_NEGATIVE_CONTROL"


def test_via_align_reference_contaminated(tmp_path):
    q, t, n = tmp_path / "q.txt", tmp_path / "t.txt", tmp_path / "n.txt"
    _write(q, "A\nB\nC\n")
    _write(t, "A\nB\nC\nD\n")
    _write(n, "A\nB\nC\nD\nE\n")
    rec = run_via_align_with_receipt("via-fail", q, t, n, gate=gate(tmp_path), mode="reference")
    assert rec["body"]["verdict"] == "FAIL"
    assert rec["body"]["finding_class"] == "CONTROL_CONTAMINATION"


def test_via_align_reference_null_result(tmp_path):
    q, t, n = tmp_path / "q.txt", tmp_path / "t.txt", tmp_path / "n.txt"
    _write(q, "A\nB\nC\n")
    _write(t, "X\nY\nZ\n")
    _write(n, "P\nQ\nR\n")
    rec = run_via_align_with_receipt("via-null", q, t, n, gate=gate(tmp_path), mode="reference")
    assert rec["body"]["verdict"] == "PASS"
    assert rec["body"]["finding_class"] == "NULL_RESULT_VERIFIED"
