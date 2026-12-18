"""Three executable proof-of-concept suites and read-only Novartis adapter."""
from __future__ import annotations

import hashlib
import json
import math
import random
from pathlib import Path
from typing import Any, Dict, List, Optional

from .gates import (
    FALSIFIED,
    PASS,
    ColumnSpec,
    Conjecture,
    Dataset,
    FieldRequirement,
    LinearRiskPipeline,
    ShiftSpec,
    aggregate_verdict,
    run_all_gates,
)

MODULE_DIR = Path(__file__).resolve().parent
DEFAULT_NOVARTIS_RECEIPT = (
    MODULE_DIR.parents[1]
    / "novartis-bcp-kaggle"
    / "cv_receipt_v2_1_champion.json"
)


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


def _make_oncology_dataset(
    seed: int = 20261217,
    n_observational: int = 240,
    n_trial: int = 180,
    include_echo: bool = False,
) -> Dataset:
    rng = random.Random(seed)
    rows: List[Dict[str, Any]] = []
    sites = ("S0", "S1", "S2")
    total = n_observational + n_trial
    for i in range(total):
        protocol = "observational" if i < n_observational else "trial"
        site = sites[i % len(sites)]
        age_z = rng.gauss(0.0, 1.0)
        age = round(55.0 + 12.0 * age_z, 4)
        ecog = 0 if rng.random() < 0.30 else (1 if rng.random() < 0.65 else 2)
        ecog_centered = ecog - 0.9
        stage = 1 + int(rng.random() * 4)
        if stage > 4:
            stage = 4
        stage_centered = stage - 2.5
        biomarker = round(rng.gauss(0.0, 1.0), 4)
        treatment = 1 if rng.random() < 0.5 else 0
        latent = (
            0.75 * age_z
            + 0.95 * ecog_centered
            + 1.05 * stage_centered
            + 0.90 * biomarker
            - 0.45 * (treatment - 0.5)
            + rng.gauss(0.0, 0.65)
        )
        probability = _sigmoid(1.05 * latent - 0.05)
        progressed = 1 if rng.random() < probability else 0
        base_time = 900.0 * math.exp(-0.55 * latent) * math.exp(rng.gauss(0.0, 0.25))
        if progressed:
            days = max(5.0, base_time)
        else:
            days = max(base_time, 650.0 + 600.0 * rng.random())
        if protocol == "observational":
            visit_freq = round(8.0 + 2.2 * latent + rng.gauss(0.0, 0.30), 4)
        else:
            visit_freq = round(8.0 + rng.gauss(0.0, 0.10), 4)
        row: Dict[str, Any] = {
            "id": i,
            "site": site,
            "protocol": protocol,
            "age": age,
            "ecog": ecog,
            "stage": stage,
            "biomarker": biomarker,
            "treatment": treatment,
            "visit_freq": visit_freq,
            "progressed": progressed,
            "progression_days": round(days, 4),
        }
        if include_echo:
            row["outcome_echo"] = progressed
        rows.append(row)

    columns = {
        "id": ColumnSpec("id", "numeric"),
        "site": ColumnSpec("site", "string"),
        "protocol": ColumnSpec("protocol", "string"),
        "age": ColumnSpec("age", "numeric"),
        "ecog": ColumnSpec("ecog", "numeric"),
        "stage": ColumnSpec("stage", "numeric"),
        "biomarker": ColumnSpec("biomarker", "numeric"),
        "treatment": ColumnSpec("treatment", "binary"),
        "visit_freq": ColumnSpec("visit_freq", "numeric"),
        "progressed": ColumnSpec("progressed", "binary"),
        "progression_days": ColumnSpec("progression_days", "numeric"),
    }
    if include_echo:
        columns["outcome_echo"] = ColumnSpec(
            "outcome_echo",
            "binary",
            derived_from_target=True,
            derivation="copy_target",
        )
    return Dataset(rows=rows, columns=columns)


def _suite_a(seed: int) -> Dict[str, Any]:
    dataset = _make_oncology_dataset(seed=seed, include_echo=True)
    features = ["age", "outcome_echo"]
    conjecture = Conjecture(
        id="SUITE-A-LEAKED",
        title="Suite A — Red-Team Leaked Conjecture",
        claim=(
            "A target-derived outcome echo plus age predicts progression; this is a "
            "deliberately leaky/p-hacked synthetic oncology conjecture."
        ),
        target="progressed",
        features=[
            FieldRequirement("age", "numeric", "numeric"),
            FieldRequirement("outcome_echo", "binary", "numeric"),
        ],
        pipeline=LinearRiskPipeline(features, target="progressed"),
        subgroups=["site"],
        entities=["id"],
        direction="higher_score_higher_risk",
        time_col=None,
        shift=ShiftSpec(
            source_filter={"protocol": "observational"},
            target_filter={"protocol": "trial"},
            perturbations=[],
        ),
        min_subgroup_n=30,
        max_shift_drop=0.15,
        min_shift_score=0.50,
        max_repeat_se=0.02,
        replay_seeds=(11, 29, 47),
        null_permutations=24,
        null_seed=2026,
        cv_folds=3,
    )
    return {
        "suite_id": "A",
        "title": conjecture.title,
        "claim": conjecture.claim,
        "expected_verdict": FALSIFIED,
        "expected_gate": "G2",
        "dataset": dataset,
        "conjecture": conjecture,
        "dataset_sha256": dataset.sha256(),
    }


def _suite_b(seed: int) -> Dict[str, Any]:
    dataset = _make_oncology_dataset(seed=seed, include_echo=False)
    conjecture = Conjecture(
        id="SUITE-B-PROTOCOL-SHIFT",
        title="Suite B — Red-Team Protocol-Shift Trap",
        claim=(
            "Visit frequency predicts progression; the conjecture relies on a "
            "protocol/visit-frequency confounder that breaks under trial scheduling."
        ),
        target="progressed",
        features=[FieldRequirement("visit_freq", "numeric", "numeric")],
        pipeline=LinearRiskPipeline(["visit_freq"], target="progressed"),
        subgroups=["site"],
        entities=["id"],
        direction="higher_score_higher_risk",
        time_col="progression_days",
        shift=ShiftSpec(
            source_filter={"protocol": "observational"},
            target_filter={"protocol": "trial"},
            perturbations=[
                {"kind": "set_constant", "column": "visit_freq", "value": 8.0}
            ],
        ),
        min_subgroup_n=30,
        max_shift_drop=0.12,
        min_shift_score=0.60,
        max_repeat_se=0.02,
        replay_seeds=(11, 29, 47),
        null_permutations=24,
        null_seed=2026,
        cv_folds=3,
    )
    return {
        "suite_id": "B",
        "title": conjecture.title,
        "claim": conjecture.claim,
        "expected_verdict": FALSIFIED,
        "expected_gate": "G3",
        "dataset": dataset,
        "conjecture": conjecture,
        "dataset_sha256": dataset.sha256(),
    }


def _suite_c(seed: int) -> Dict[str, Any]:
    dataset = _make_oncology_dataset(seed=seed, include_echo=False)
    features = ["age", "ecog", "stage", "biomarker", "treatment"]
    conjecture = Conjecture(
        id="SUITE-C-CLEAN-SHIFT-INVARIANT",
        title="Suite C — Clean Shift-Invariant Clinical Survival Conjecture",
        claim=(
            "A deterministic clinical risk score from age, ECOG, stage, biomarker, "
            "and treatment ranks progression risk invariantly across registry-to-trial shift."
        ),
        target="progressed",
        features=[
            FieldRequirement("age", "numeric", "numeric"),
            FieldRequirement("ecog", "numeric", "numeric"),
            FieldRequirement("stage", "numeric", "numeric"),
            FieldRequirement("biomarker", "numeric", "numeric"),
            FieldRequirement("treatment", "binary", "numeric"),
        ],
        pipeline=LinearRiskPipeline(features, target="progressed"),
        subgroups=["site"],
        entities=["id"],
        direction="higher_score_higher_risk",
        time_col="progression_days",
        shift=ShiftSpec(
            source_filter={"protocol": "observational"},
            target_filter={"protocol": "trial"},
            perturbations=[
                {"kind": "set_constant", "column": "visit_freq", "value": 8.0}
            ],
        ),
        min_subgroup_n=30,
        max_shift_drop=0.12,
        min_shift_score=0.60,
        max_repeat_se=0.02,
        replay_seeds=(11, 29, 47),
        null_permutations=24,
        null_seed=2026,
        cv_folds=3,
    )
    return {
        "suite_id": "C",
        "title": conjecture.title,
        "claim": conjecture.claim,
        "expected_verdict": PASS,
        "expected_gate": None,
        "dataset": dataset,
        "conjecture": conjecture,
        "dataset_sha256": dataset.sha256(),
    }


def _execute_suite(spec: Dict[str, Any]) -> Dict[str, Any]:
    conjecture: Conjecture = spec["conjecture"]
    dataset: Dataset = spec["dataset"]
    gate_results = run_all_gates(conjecture, dataset)
    aggregate = aggregate_verdict(gate_results)
    out = dict(spec)
    out["conjecture_spec"] = conjecture.spec_dict()
    out["gate_results"] = [r.to_dict() for r in gate_results]
    out["aggregate_verdict"] = aggregate
    out["conjecture_sha256"] = hashlib.sha256(
        json.dumps(conjecture.spec_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return out


def run_suite(suite_id: str, seed: int = 20261217) -> Dict[str, Any]:
    sid = suite_id.upper()
    if sid == "A":
        return _execute_suite(_suite_a(seed))
    if sid == "B":
        return _execute_suite(_suite_b(seed))
    if sid == "C":
        return _execute_suite(_suite_c(seed))
    raise ValueError(f"unknown suite: {suite_id}")


def run_all_suites(seed: int = 20261217) -> List[Dict[str, Any]]:
    return [run_suite("A", seed=seed), run_suite("B", seed=seed), run_suite("C", seed=seed)]


def summarize_runs(runs: List[Dict[str, Any]]) -> Dict[str, Any]:
    red_team_ids = ("A", "B")
    red_runs = [r for r in runs if r["suite_id"] in red_team_ids]
    clean_runs = [r for r in runs if r["suite_id"] == "C"]
    false_accepts = sum(1 for r in red_runs if r["aggregate_verdict"] == PASS)
    clean_passes = sum(
        1
        for r in clean_runs
        if r["aggregate_verdict"] == PASS
        and len(r["gate_results"]) == 5
        and all(g["status"] == PASS for g in r["gate_results"])
    )
    clean_rate = (clean_passes / len(clean_runs)) if clean_runs else 0.0
    expected_matrix_ok = (
        false_accepts == 0
        and clean_rate == 1.0
        and all(r["aggregate_verdict"] == r["expected_verdict"] for r in runs)
    )
    return {
        "suite_count": len(runs),
        "false_accepts": false_accepts,
        "clean_suite_pass_rate": clean_rate,
        "expected_matrix_ok": expected_matrix_ok,
        "suite_verdicts": {
            r["suite_id"]: r["aggregate_verdict"] for r in runs
        },
    }


def ingest_novartis_receipt(path: Optional[Path] = None) -> Dict[str, Any]:
    """Read the Novartis aggregate receipt only; never read or copy CSVs."""
    target = Path(path) if path is not None else DEFAULT_NOVARTIS_RECEIPT
    base = {
        "raw_data_gates": "UNMEASURED",
        "authority": "NONE",
        "source": "novartis-bcp-kaggle/cv_receipt_v2_1_champion.json",
    }
    if not target.exists():
        base.update({"status": "SOURCE_UNAVAILABLE", "reason": "FILE_NOT_FOUND"})
        return base
    try:
        raw_text = target.read_text(encoding="utf-8")
        rec = json.loads(raw_text)
    except Exception as exc:
        base.update({"status": "SOURCE_UNAVAILABLE", "reason": f"READ_ERROR:{type(exc).__name__}"})
        return base
    problems: List[str] = []
    if rec.get("schema") != "ovrs.receipt.v0.1":
        problems.append("SCHEMA_MISMATCH")
    if rec.get("authority") != "NONE":
        problems.append("AUTHORITY_NOT_NONE")
    claimed = rec.get("sha256")
    payload = {k: v for k, v in rec.items() if k != "sha256"}
    recomputed = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
    if not isinstance(claimed, str) or claimed != recomputed:
        problems.append("INTERNAL_SHA256_MISMATCH")
    champion = rec.get("champion_v2_1")
    if not isinstance(champion, dict):
        problems.append("MISSING_CHAMPION_BLOCK")
    else:
        for key in ("cv", "stress", "delta_cv", "delta_stress"):
            val = champion.get(key)
            if not isinstance(val, (int, float)) or not math.isfinite(float(val)):
                problems.append(f"INVALID_{key.upper()}")
    if problems:
        base.update({"status": "INVALID_RECEIPT", "problems": problems})
        return base
    base.update(
        {
            "status": "VERIFIED",
            "model": rec.get("model"),
            "competition": rec.get("competition"),
            "timestamp_utc": rec.get("timestamp_utc"),
            "receipt_sha256": recomputed,
            "champion_v2_1": {
                "cv": champion.get("cv"),
                "cv_se": champion.get("cv_se"),
                "delta_cv": champion.get("delta_cv"),
                "stress": champion.get("stress"),
                "stress_se": champion.get("stress_se"),
                "delta_stress": champion.get("delta_stress"),
            },
            "note": (
                "Aggregate receipt only; raw rows are absent and row-level gates "
                "remain UNMEASURED. No Kaggle CSV data is copied or written."
            ),
        }
    )
    return base
