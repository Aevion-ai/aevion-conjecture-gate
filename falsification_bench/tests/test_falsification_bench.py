"""Unit and integration tests for the Aevion Falsification Bench."""
from __future__ import annotations

import base64
import hashlib
import json
import math
import random
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

import pytest


@contextmanager
def temp_workspace():
    with tempfile.TemporaryDirectory(prefix="falsification_bench_test_") as d:
        yield Path(d)

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from falsification_bench.benchmarks import (
    ingest_novartis_receipt,
    run_all_suites,
    run_suite,
)
from falsification_bench.dossier import (
    BADGE_BASE,
    Ed25519Signer,
    build_receipt,
    canonical_json,
    render_report,
    seal_receipt,
    verify_receipt,
)
from falsification_bench.gates import (
    FALSIFIED,
    PASS,
    UNMEASURED,
    ColumnSpec,
    Conjecture,
    Dataset,
    FieldRequirement,
    GateResult,
    LinearRiskPipeline,
    ShiftSpec,
    aggregate_verdict,
    run_all_gates,
    run_gate1_schema,
    run_gate2_shuffle,
    run_gate3_shift,
    run_gate4_subgroups,
    run_gate5_replay,
)


# ---------------------------------------------------------------------------
# Fixtures/helpers
# ---------------------------------------------------------------------------

def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


def make_binary_dataset(n: int = 160, seed: int = 7) -> Dataset:
    rng = random.Random(seed)
    rows = []
    for i in range(n):
        x = rng.gauss(0.0, 1.0)
        y = 1 if rng.random() < _sigmoid(1.9 * x) else 0
        rows.append(
            {
                "id": i,
                "x": round(x, 8),
                "noise": round(rng.gauss(0.0, 1.0), 8),
                "stratum": "A" if i % 2 == 0 else "B",
                "protocol": "obs" if i < n // 2 else "trial",
                "visit_freq": round(5.0 + 3.0 * x + rng.gauss(0.0, 0.25), 8),
                "target": y,
            }
        )
    columns = {
        "id": ColumnSpec("id", "numeric"),
        "x": ColumnSpec("x", "numeric"),
        "noise": ColumnSpec("noise", "numeric"),
        "stratum": ColumnSpec("stratum", "string"),
        "protocol": ColumnSpec("protocol", "string"),
        "visit_freq": ColumnSpec("visit_freq", "numeric"),
        "target": ColumnSpec("target", "binary"),
    }
    return Dataset(rows=rows, columns=columns)


def make_clean_binary_conjecture(**overrides) -> Conjecture:
    base = dict(
        id="clean-binary",
        title="Clean binary conjecture",
        claim="Higher x increases risk.",
        target="target",
        features=[FieldRequirement("x", "numeric", "numeric")],
        subgroups=["stratum"],
        direction="higher_score_higher_risk",
        pipeline=LinearRiskPipeline(["x"]),
        min_subgroup_n=20,
        null_permutations=12,
        null_seed=2026,
        cv_folds=3,
        max_repeat_se=0.05,
        replay_seeds=(11, 29, 47),
    )
    base.update(overrides)
    return Conjecture(**base)


def make_shift_dataset(n_per_protocol: int = 90, seed: int = 19) -> Dataset:
    rng = random.Random(seed)
    rows = []
    idx = 0
    for protocol in ("obs", "trial"):
        for _ in range(n_per_protocol):
            x = rng.gauss(0.0, 1.0)
            y = 1 if rng.random() < _sigmoid(1.9 * x) else 0
            visit = 5.0 + 3.0 * x + rng.gauss(0.0, 0.15) if protocol == "obs" else 5.0
            rows.append(
                {
                    "id": idx,
                    "x": round(x, 8),
                    "protocol": protocol,
                    "visit_freq": round(visit, 8),
                    "target": y,
                }
            )
            idx += 1
    columns = {
        "id": ColumnSpec("id", "numeric"),
        "x": ColumnSpec("x", "numeric"),
        "protocol": ColumnSpec("protocol", "string"),
        "visit_freq": ColumnSpec("visit_freq", "numeric"),
        "target": ColumnSpec("target", "binary"),
    }
    return Dataset(rows=rows, columns=columns)


class FixedScorePipeline:
    def __init__(self, score_col: str):
        self.score_col = score_col

    def fit_predict(self, train_rows, eval_rows, seed=0):
        return [float(r[self.score_col]) for r in eval_rows]


class NonDeterministicPipeline:
    def __init__(self):
        self.calls = 0

    def fit_predict(self, train_rows, eval_rows, seed=0):
        self.calls += 1
        rng = random.Random(1000003 * self.calls + 97 * seed)
        return [rng.random() for _ in eval_rows]


class SeedSensitivePipeline:
    def fit_predict(self, train_rows, eval_rows, seed=0):
        sign = 1.0 if seed % 2 == 0 else -1.0
        return [sign * float(r["x"]) for r in eval_rows]


# ---------------------------------------------------------------------------
# Gate 1: Schema & Grounding
# ---------------------------------------------------------------------------

def test_gate1_valid_schema_passes():
    ds = make_binary_dataset(60)
    c = make_clean_binary_conjecture()
    result = run_gate1_schema(c, ds)
    assert result.status == PASS
    assert result.observed == 0


def test_gate1_missing_feature_is_falsified():
    ds = make_binary_dataset(60)
    c = make_clean_binary_conjecture(
        features=[FieldRequirement("does_not_exist", "numeric", "numeric")]
    )
    result = run_gate1_schema(c, ds)
    assert result.status == FALSIFIED
    assert result.counterexample["reason"] == "MISSING_FIELD"
    assert result.counterexample["field"] == "does_not_exist"


def test_gate1_regex_on_binary_column_is_falsified():
    ds = make_binary_dataset(60)
    c = make_clean_binary_conjecture(
        features=[FieldRequirement("target", "string", "regex_string_match")]
    )
    result = run_gate1_schema(c, ds)
    assert result.status == FALSIFIED
    assert result.counterexample["reason"] in {"DTYPE_MISMATCH", "OPERATION_TYPE_MISMATCH"}
    assert result.counterexample["field"] == "target"


def test_gate1_constant_feature_is_falsified():
    ds = make_binary_dataset(60)
    for row in ds.rows:
        row["noise"] = 4.0
    c = make_clean_binary_conjecture(
        features=[FieldRequirement("noise", "numeric", "numeric")]
    )
    result = run_gate1_schema(c, ds)
    assert result.status == FALSIFIED
    assert result.counterexample["reason"] == "CONSTANT_FIELD"
    assert result.counterexample["field"] == "noise"


def test_gate1_missing_target_and_subgroup_are_falsified():
    ds = make_binary_dataset(60)
    c = make_clean_binary_conjecture(target="missing_target", subgroups=["missing_group"])
    result = run_gate1_schema(c, ds)
    assert result.status == FALSIFIED
    reasons = {v["reason"] for v in result.details["violations"]}
    assert "MISSING_TARGET" in reasons
    assert "MISSING_SUBGROUP" in reasons


# ---------------------------------------------------------------------------
# Gate 2: Shuffled-Label Null
# ---------------------------------------------------------------------------

def test_gate2_clean_pipeline_passes():
    ds = make_binary_dataset(140)
    c = make_clean_binary_conjecture()
    result = run_gate2_shuffle(c, ds)
    assert result.status == PASS
    assert result.observed <= result.threshold
    assert result.metric == "null_score"


def test_gate2_target_leakage_is_falsified():
    ds = make_binary_dataset(140)
    for row in ds.rows:
        row["outcome_echo"] = row["target"]
    ds.columns["outcome_echo"] = ColumnSpec(
        "outcome_echo", "binary", derived_from_target=True, derivation="copy_target"
    )
    c = make_clean_binary_conjecture(
        id="leaky",
        features=[FieldRequirement("outcome_echo", "binary", "numeric")],
        pipeline=LinearRiskPipeline(["outcome_echo"]),
        null_permutations=12,
    )
    result = run_gate2_shuffle(c, ds)
    assert result.status == FALSIFIED
    assert result.observed > result.threshold
    assert result.counterexample["threshold"] == pytest.approx(result.threshold)
    assert result.counterexample["null_score"] == pytest.approx(result.observed)


def test_gate2_is_deterministic_for_same_seed():
    ds = make_binary_dataset(100)
    c = make_clean_binary_conjecture(null_permutations=8)
    a = run_gate2_shuffle(c, ds)
    b = run_gate2_shuffle(c, ds)
    assert a.to_dict() == b.to_dict()


# ---------------------------------------------------------------------------
# Gate 3: Domain-Shift Stress
# ---------------------------------------------------------------------------

def test_gate3_shift_invariant_passes():
    ds = make_shift_dataset(100)
    c = make_clean_binary_conjecture(
        id="shift-invariant",
        shift=ShiftSpec(
            source_filter={"protocol": "obs"},
            target_filter={"protocol": "trial"},
            perturbations=[],
        ),
        max_shift_drop=0.15,
        min_shift_score=0.60,
    )
    result = run_gate3_shift(c, ds)
    assert result.status == PASS
    assert result.observed <= result.threshold
    assert result.details["shifted_score"] >= 0.60


def test_gate3_visit_frequency_confounder_collapses():
    ds = make_shift_dataset(90)
    c = make_clean_binary_conjecture(
        id="visit-confounded",
        features=[FieldRequirement("visit_freq", "numeric", "numeric")],
        pipeline=LinearRiskPipeline(["visit_freq"]),
        shift=ShiftSpec(
            source_filter={"protocol": "obs"},
            target_filter={"protocol": "trial"},
            perturbations=[{"kind": "set_constant", "column": "visit_freq", "value": 5.0}],
        ),
        max_shift_drop=0.15,
        min_shift_score=0.60,
    )
    result = run_gate3_shift(c, ds)
    assert result.status == FALSIFIED
    assert result.details["baseline_score"] > 0.70
    assert result.details["shifted_score"] <= 0.55
    assert result.counterexample["shifted_score"] <= result.counterexample["min_shift_score"]


def test_gate3_missing_stratum_is_unmeasured():
    ds = make_shift_dataset(30)
    c = make_clean_binary_conjecture(
        shift=ShiftSpec(
            source_filter={"protocol": "absent"},
            target_filter={"protocol": "trial"},
            perturbations=[],
        )
    )
    result = run_gate3_shift(c, ds)
    assert result.status == UNMEASURED


# ---------------------------------------------------------------------------
# Gate 4: Subgroup & Confounder Invariance
# ---------------------------------------------------------------------------

def test_gate4_consistent_subgroups_pass():
    ds = make_binary_dataset(160)
    c = make_clean_binary_conjecture()
    result = run_gate4_subgroups(c, ds)
    assert result.status == PASS
    assert result.details["pooled_score"] > 0.5
    assert len(result.details["subgroups"]) == 2


def test_gate4_simpson_reversal_is_falsified():
    rows = []
    specs = [
        ("A", 9.0, 20, 19),
        ("A", 11.0, 20, 11),
        ("B", -1.0, 20, 1),
        ("B", 1.0, 20, 9),
    ]
    idx = 0
    for stratum, score, n, positives in specs:
        for j in range(n):
            y = 1 if j < positives else 0
            rows.append(
                {
                    "id": idx,
                    "fixed_score": score + (0.001 * j),
                    "stratum": stratum,
                    "target": y,
                }
            )
            idx += 1
    columns = {
        "id": ColumnSpec("id", "numeric"),
        "fixed_score": ColumnSpec("fixed_score", "numeric"),
        "stratum": ColumnSpec("stratum", "string"),
        "target": ColumnSpec("target", "binary"),
    }
    ds = Dataset(rows=rows, columns=columns)
    c = make_clean_binary_conjecture(
        id="simpson",
        features=[FieldRequirement("fixed_score", "numeric", "numeric")],
        pipeline=FixedScorePipeline("fixed_score"),
        subgroups=["stratum"],
        min_subgroup_n=20,
        cv_folds=2,
    )
    result = run_gate4_subgroups(c, ds)
    assert result.status == FALSIFIED
    assert result.details["pooled_score"] > 0.5
    assert result.counterexample["subgroup"] == "stratum"
    assert result.counterexample["subgroup_value"] == "A"
    assert result.counterexample["subgroup_score"] < 0.5


# ---------------------------------------------------------------------------
# Gate 5: Independent Replay & Determinism
# ---------------------------------------------------------------------------

def test_gate5_deterministic_pipeline_passes():
    ds = make_binary_dataset(120)
    c = make_clean_binary_conjecture()
    result = run_gate5_replay(c, ds)
    assert result.status == PASS
    assert result.details["all_hashes_match"] is True
    assert result.observed <= result.threshold
    assert all(len(h) == 64 for h in result.details["artifact_hashes"].values())


def test_gate5_nondeterministic_pipeline_is_falsified():
    ds = make_binary_dataset(100)
    c = make_clean_binary_conjecture(pipeline=NonDeterministicPipeline(), replay_seeds=(11, 29))
    result = run_gate5_replay(c, ds)
    assert result.status == FALSIFIED
    assert result.details["all_hashes_match"] is False
    assert result.counterexample["reason"] == "HASH_MISMATCH"


def test_gate5_seed_instability_is_falsified():
    ds = make_binary_dataset(120)
    c = make_clean_binary_conjecture(
        pipeline=SeedSensitivePipeline(),
        replay_seeds=(2, 3),
        max_repeat_se=0.02,
    )
    result = run_gate5_replay(c, ds)
    assert result.status == FALSIFIED
    assert result.counterexample["reason"] in {"REPEAT_SE_TOO_HIGH", "HASH_MISMATCH"}
    assert result.details["repeat_se"] > 0.02


# ---------------------------------------------------------------------------
# Verdict monotonicity
# ---------------------------------------------------------------------------

def _result(gate: str, status: str) -> GateResult:
    return GateResult(
        gate=gate,
        name=f"gate-{gate}",
        status=status,
        metric="test_metric",
        observed=0.0,
        threshold=0.0,
        counterexample={},
        details={},
    )


def test_aggregate_verdict_all_pass_is_pass():
    assert aggregate_verdict([_result(f"G{i}", PASS) for i in range(1, 6)]) == PASS


def test_aggregate_verdict_4_of_5_pass_plus_one_falsified_cannot_pass():
    results = [_result(f"G{i}", PASS) for i in range(1, 5)] + [_result("G5", FALSIFIED)]
    assert aggregate_verdict(results) == FALSIFIED
    assert aggregate_verdict(results) != PASS


def test_aggregate_verdict_unmeasured_hard_holds():
    results = [_result(f"G{i}", PASS) for i in range(1, 5)] + [_result("G5", UNMEASURED)]
    assert aggregate_verdict(results) == "HOLD"


# ---------------------------------------------------------------------------
# Receipt sealing, monotonicity, and HTML dossier
# ---------------------------------------------------------------------------

def _eval_with_statuses(statuses: list[str], suite_id: str = "T"):
    gates = []
    for i, st in enumerate(statuses, 1):
        gates.append(
            GateResult(
                gate=f"G{i}",
                name=f"Gate {i}",
                status=st,
                metric="metric",
                observed=0.1 if st == PASS else 0.9,
                threshold=0.5,
                counterexample={} if st == PASS else {"counterexample": f"gate-{i}-failed"},
                details={},
            ).to_dict()
        )
    return {
        "suite_id": suite_id,
        "title": f"Suite {suite_id}",
        "claim": "Test claim",
        "dataset_sha256": "a" * 64,
        "gate_results": gates,
        "aggregate_verdict": aggregate_verdict(
            [GateResult(**g) for g in gates]
        ),
    }


def test_receipt_4_of_5_pass_plus_falsified_cannot_emit_pass():
    ev = _eval_with_statuses([PASS, PASS, FALSIFIED, PASS, PASS], suite_id="MONO")
    signer = Ed25519Signer(b"\x01" * 32)
    rec = build_receipt(ev, signer=signer)
    assert rec["body"]["dossier_verdict"] == FALSIFIED
    assert rec["body"]["verdict"] == "FAIL"
    assert rec["body"]["readiness"] is False
    assert rec["body"]["badge_eligible"] is False
    assert "badge_url" not in rec
    ok, errors = verify_receipt(rec)
    assert ok, errors


def test_receipt_4_of_5_pass_plus_unmeasured_holds():
    ev = _eval_with_statuses([PASS, PASS, UNMEASURED, PASS, PASS], suite_id="HOLD")
    rec = build_receipt(ev, signer=Ed25519Signer(b"\x02" * 32))
    assert rec["body"]["dossier_verdict"] == "HOLD"
    assert rec["body"]["verdict"] == "HOLD"
    assert rec["body"]["readiness"] is False
    assert "badge_url" not in rec


class _FakeUrlopenResponse:
    def __init__(self, payload):
        self._data = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _fake_seal_urlopen(request, timeout=0):
    receipt = json.loads(request.data.decode("utf-8"))
    return _FakeUrlopenResponse({
        "receipt_hash": receipt["receipt_hash"],
        "verdict": "PASS",
        "verify_url": f"https://aevion.ai/verify/{receipt['receipt_hash']}",
    })


def test_receipt_ed25519_signature_badge_and_tamper_detection():
    ev = _eval_with_statuses([PASS] * 5, suite_id="OK")
    signer = Ed25519Signer(b"\x03" * 32)
    rec = build_receipt(ev, signer=signer)
    assert rec["body"]["schema"] == "ovrs.receipt.v0.1"
    assert rec["body"]["authority"] == "NONE"
    assert rec["body"]["promotion"] == "HOLD"
    assert rec["body"]["dossier_verdict"] == PASS
    assert rec["body"]["verdict"] == PASS
    assert rec["body"]["readiness"] is True
    assert rec["body"]["badge_eligible"] is True
    assert rec["signer_mode"] == "PROVIDED_KEY"
    assert "badge_url" not in rec
    assert verify_receipt(rec)[0] is True

    tampered = json.loads(json.dumps(rec))
    tampered["body"]["readiness"] = False
    ok, errors = verify_receipt(tampered)
    assert ok is False
    assert any("PAYLOAD_HASH_MISMATCH" in e for e in errors)

    bad_sig = json.loads(json.dumps(rec))
    bad_sig["signature"]["value_b64"] = base64.b64encode(b"\x00" * 64).decode()
    ok, errors = verify_receipt(bad_sig)
    assert ok is False
    assert any("SIGNATURE_INVALID" in e for e in errors)

    bad_signer_mode = json.loads(json.dumps(rec))
    bad_signer_mode["signer_mode"] = "EPHEMERAL_LOCAL_DEV"
    ok, errors = verify_receipt(bad_signer_mode)
    assert ok is False
    assert any("SIGNER_MODE_MISMATCH" in e for e in errors)


def test_offline_seal_fallback_and_withheld_badge():
    ev = _eval_with_statuses([PASS] * 5, suite_id="OFF")
    rec = build_receipt(ev, signer=Ed25519Signer(b"\x04" * 32))
    sealed = seal_receipt(rec, online=False)
    assert sealed["seal"]["status"] == "OFFLINE_LOCAL_SIGNED"
    assert sealed["seal"]["posted"] is False
    assert sealed["badge_url"] is None
    assert verify_receipt(sealed)[0] is True

    failed = build_receipt(
        _eval_with_statuses([PASS, PASS, FALSIFIED, PASS, PASS], suite_id="BAD"),
        signer=Ed25519Signer(b"\x05" * 32),
    )
    withheld = seal_receipt(failed, online=True)
    assert withheld["seal"]["status"] == "WITHHELD_NOT_READY"
    assert withheld["seal"]["posted"] is False
    assert withheld["badge_url"] is None


def test_ephemeral_signer_is_tagged_local_dev():
    ev = _eval_with_statuses([PASS] * 5, suite_id="EPH")
    rec = build_receipt(ev)
    assert rec["body"]["key_provenance"] == "EPHEMERAL"
    assert rec["body"]["authority"] == "NONE"
    assert rec["body"]["promotion"] == "HOLD"
    assert rec["signer_mode"] == "EPHEMERAL_LOCAL_DEV"
    assert verify_receipt(rec)[0] is True


def test_badge_url_is_emitted_only_after_real_online_seal_and_uses_env_base(monkeypatch):
    ev = _eval_with_statuses([PASS] * 5, suite_id="ONLINE")
    rec = build_receipt(ev, signer=Ed25519Signer(b"\x06" * 32))

    # Offline/fallback keeps badge_url null and verifies.
    offline = seal_receipt(rec, online=False)
    assert offline["seal"]["posted"] is False
    assert offline["badge_url"] is None
    assert verify_receipt(offline)[0] is True

    # Actual online seal success can emit the env-configured badge URL.
    monkeypatch.setenv("AEVION_BADGE_BASE_URL", "https://staging.example.test")
    monkeypatch.setattr("falsification_bench.dossier.urllib.request.urlopen", _fake_seal_urlopen)
    online = seal_receipt(rec, online=True)
    assert online["seal"]["status"] == "SEALED_BY_VAULT"
    assert online["seal"]["posted"] is True
    assert online["badge_url"] == (
        f"https://staging.example.test/badge/{rec['receipt_hash']}.svg"
    )
    assert verify_receipt(online)[0] is True

    # The default base is aevion.ai, never the personal workers.dev fallback.
    monkeypatch.delenv("AEVION_BADGE_BASE_URL", raising=False)
    monkeypatch.delenv("AEVION_BADGE_BASE", raising=False)
    rec2 = build_receipt(ev, signer=Ed25519Signer(b"\x08" * 32))
    online_default = seal_receipt(rec2, online=True)
    assert online_default["seal"]["posted"] is True
    assert online_default["badge_url"] == (
        f"https://aevion.ai/badge/{rec2['receipt_hash']}.svg"
    )
    assert "workers.dev" not in online_default["badge_url"]
    assert verify_receipt(online_default)[0] is True

    # A non-null badge without posted=True must be rejected.
    forged = json.loads(json.dumps(rec))
    forged["badge_url"] = f"https://aevion.ai/badge/{rec['receipt_hash']}.svg"
    ok, errors = verify_receipt(forged)
    assert ok is False
    assert any("BADGE_WITHOUT_ONLINE_SEAL" in e for e in errors)


def test_content_hash_stable_across_timestamps_receipt_hash_distinct():
    # Two issuances of the same content at different times must share content_hash
    # (deterministic content identity, excludes timestamp_utc) but differ in
    # receipt_hash (issuance seal, includes timestamp_utc), and both must verify.
    ev = _eval_with_statuses([PASS] * 5, suite_id="DET")
    signer = Ed25519Signer(b"\x07" * 32)
    r1 = build_receipt(ev, signer=signer, timestamp="2026-12-17T00:00:00+00:00")
    r2 = build_receipt(ev, signer=signer, timestamp="2026-12-18T00:00:00+00:00")
    assert r1["content_hash"] == r2["content_hash"], "content_hash must exclude timestamp_utc"
    assert r1["receipt_hash"] != r2["receipt_hash"], "receipt_hash must include timestamp_utc"
    assert r1["body"]["timestamp_utc"] != r2["body"]["timestamp_utc"]
    ok1, err1 = verify_receipt(r1)
    ok2, err2 = verify_receipt(r2)
    assert ok1, err1
    assert ok2, err2


def test_html_dossier_contains_tables_counterexamples_and_badge(monkeypatch):
    monkeypatch.delenv("AEVION_BADGE_BASE_URL", raising=False)
    monkeypatch.delenv("AEVION_BADGE_BASE", raising=False)
    monkeypatch.setattr("falsification_bench.dossier.urllib.request.urlopen", _fake_seal_urlopen)
    passed = build_receipt(_eval_with_statuses([PASS] * 5, suite_id="GOOD"))
    sealed_passed = seal_receipt(passed, online=True)
    failed = build_receipt(_eval_with_statuses([PASS, FALSIFIED, PASS, PASS, PASS], suite_id="RED"))
    sealed_failed = seal_receipt(failed, online=False)
    html = render_report(
        [
            {"evaluation": _eval_with_statuses([PASS] * 5, "GOOD"), "receipt": sealed_passed, "seal": sealed_passed["seal"]},
            {"evaluation": _eval_with_statuses([PASS, FALSIFIED, PASS, PASS, PASS], "RED"), "receipt": sealed_failed, "seal": sealed_failed["seal"]},
        ],
        novartis_evidence={"status": "SOURCE_UNAVAILABLE", "raw_data_gates": "UNMEASURED"},
    )
    assert "<!doctype html>" in html.lower()
    assert sealed_passed["badge_url"] in html
    assert sealed_passed["badge_url"].startswith("https://aevion.ai/badge/")
    assert "workers.dev" not in html
    assert "badge withheld" in html
    assert sealed_failed["receipt_hash"] in html
    assert "Gate 2" in html
    assert "gate-2-failed" in html
    assert "authority" in html.lower() and "NONE" in html
    assert "SOURCE_UNAVAILABLE" in html
    assert "<script" not in html.lower()


def test_html_escapes_untrusted_strings():
    ev = _eval_with_statuses([PASS] * 5, suite_id="XSS")
    ev["title"] = "<script>alert(1)</script>"
    rec = build_receipt(ev)
    html = render_report([{"evaluation": ev, "receipt": rec, "seal": seal_receipt(rec, online=False)}])
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


# ---------------------------------------------------------------------------
# Benchmarks A/B/C and Novartis read-only adapter
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def suite_runs():
    return {r["suite_id"]: r for r in run_all_suites()}


def test_suite_a_red_team_leak_is_falsified_by_gate2(suite_runs):
    r = suite_runs["A"]
    assert r["aggregate_verdict"] == FALSIFIED
    by_gate = {g["gate"]: g for g in r["gate_results"]}
    assert by_gate["G2"]["status"] == FALSIFIED
    assert by_gate["G2"]["observed"] > by_gate["G2"]["threshold"]


def test_suite_b_protocol_shift_trap_is_falsified_by_gate3(suite_runs):
    r = suite_runs["B"]
    assert r["aggregate_verdict"] == FALSIFIED
    by_gate = {g["gate"]: g for g in r["gate_results"]}
    assert by_gate["G3"]["status"] == FALSIFIED
    assert by_gate["G3"]["details"]["shifted_score"] < by_gate["G3"]["details"]["baseline_score"]


def test_suite_c_clean_conjecture_passes_all_five(suite_runs):
    r = suite_runs["C"]
    assert r["aggregate_verdict"] == PASS
    assert len(r["gate_results"]) == 5
    assert all(g["status"] == PASS for g in r["gate_results"])
    rec = build_receipt(r)
    assert rec["body"]["authority"] == "NONE"
    assert rec["body"]["readiness"] is True
    assert verify_receipt(rec)[0] is True


def test_zero_false_accepts_and_full_clean_pass(suite_runs):
    false_accepts = sum(
        1
        for sid in ("A", "B")
        if suite_runs[sid]["aggregate_verdict"] == PASS
    )
    clean_pass = suite_runs["C"]["aggregate_verdict"] == PASS and all(
        g["status"] == PASS for g in suite_runs["C"]["gate_results"]
    )
    assert false_accepts == 0
    assert clean_pass is True


def test_novartis_adapter_missing_file_is_source_unavailable():
    with temp_workspace() as tmp_path:
        ev = ingest_novartis_receipt(tmp_path / "missing.json")
        assert ev["status"] == "SOURCE_UNAVAILABLE"
        assert ev["raw_data_gates"] == "UNMEASURED"


def test_novartis_adapter_validates_read_only_receipt():
    with temp_workspace() as tmp_path:
        _assert_valid_novartis_receipt(tmp_path)


def _assert_valid_novartis_receipt(tmp_path):
    path = tmp_path / "cv_receipt_v2_1_champion.json"
    rec = {
        "schema": "ovrs.receipt.v0.1",
        "model": "test",
        "competition": "novartis-breastcancer",
        "authority": "NONE",
        "promotion": "HOLD",
        "incumbent_071": {"cv": 0.62, "stress": 0.63},
        "champion_v2_1": {
            "cv": 0.64,
            "cv_se": 0.001,
            "delta_cv": 0.02,
            "stress": 0.65,
            "stress_se": 0.001,
            "delta_stress": 0.02,
            "fold_cv": [0.63, 0.65],
            "fold_stress": [0.64, 0.66],
        },
    }
    rec["sha256"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
    path.write_text(json.dumps(rec), encoding="utf-8")
    before = path.read_bytes()
    ev = ingest_novartis_receipt(path)
    assert ev["status"] == "VERIFIED"
    assert ev["raw_data_gates"] == "UNMEASURED"
    assert ev["authority"] == "NONE"
    assert path.read_bytes() == before


def test_zero_kaggle_csv_leakage_in_package():
    pkg_dir = Path(__file__).resolve().parents[1]
    csv_files = [p for p in pkg_dir.rglob("*") if p.is_file() and p.suffix.lower() == ".csv"]
    assert csv_files == []
    for py in pkg_dir.rglob("*.py"):
        if py.name == "test_falsification_bench.py":
            continue
        text = py.read_text(encoding="utf-8").lower()
        assert ".csv" not in text


# ---------------------------------------------------------------------------
# CLI end-to-end
# ---------------------------------------------------------------------------

def test_cli_run_all_writes_report_and_verifiable_receipts():
    with temp_workspace() as tmp_path:
        out = tmp_path / "report.html"
        receipts_out = tmp_path / "receipts.json"
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "falsification_bench.cli",
                "run",
                "--suite",
                "all",
                "--out",
                str(out),
                "--receipts-out",
                str(receipts_out),
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
        assert out.exists()
        assert out.read_text(encoding="utf-8").startswith("<!doctype html>")
        assert receipts_out.exists()
        bundle = json.loads(receipts_out.read_text(encoding="utf-8"))
        assert len(bundle["receipts"]) == 3
        for rec in bundle["receipts"]:
            ok, errors = verify_receipt(rec)
            assert ok, errors
        summary = json.loads(proc.stdout)
        assert summary["false_accepts"] == 0
        assert summary["clean_suite_pass_rate"] == 1.0
        assert len({r["receipt_hash"] for r in bundle["receipts"]}) == 3
