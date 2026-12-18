"""Parameterized codon-reassignment spec adapter for Cluster A conjectures.

The adapter converts a versioned conjecture spec plus a site-level evidence table
(JSON/JSONL-like JSON array; no raw sequence files) into the existing Dataset /
Conjecture model so all five adversarial gates can run without per-conjecture code.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .gates import (
    FALSIFIED,
    PASS,
    UNMEASURED,
    ColumnSpec,
    Conjecture,
    Dataset,
    FieldRequirement,
    LinearRiskPipeline,
    ShiftSpec,
    aggregate_verdict,
    run_all_gates,
    sha256_obj,
)

REQUIRED_EVIDENCE_FIELDS = ("codon", "homolog_aa")


class SpecError(ValueError):
    """Raised when a conjecture spec or its evidence table is invalid."""


def _normalise_codon(value: Any) -> str:
    return str(value).strip().upper().replace("U", "T")


def load_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_spec(path: Path) -> Dict[str, Any]:
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except Exception as exc:
            raise SpecError(
                "YAML parser unavailable; supply the spec as JSON (PyYAML not installed)"
            ) from exc
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise SpecError("spec must be a JSON/YAML object")
        return data
    data = load_json(path)
    if not isinstance(data, dict):
        raise SpecError("spec must be a JSON object")
    return data


def load_evidence(path: Path) -> List[Dict[str, Any]]:
    data = load_json(path)
    if isinstance(data, dict) and isinstance(data.get("rows"), list):
        data = data["rows"]
    if not isinstance(data, list):
        raise SpecError("evidence must be a JSON array or an object with a 'rows' array")
    if not all(isinstance(row, dict) for row in data):
        raise SpecError("each evidence row must be an object")
    return data


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def validate_spec(spec: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    if not isinstance(spec, dict):
        return ["SPEC_NOT_OBJECT"]
    if str(spec.get("spec_version")) != "1.0":
        errors.append("UNSUPPORTED_SPEC_VERSION")
    for field in (
        "conjecture_id",
        "cluster",
        "target_codon",
        "predicted_aa",
        "synonym_control_codon",
    ):
        if not isinstance(spec.get(field), str) or not spec.get(field, "").strip():
            errors.append(f"MISSING_OR_INVALID_{field.upper()}")
    if spec.get("cluster") not in (None, "codon_reassignment"):
        errors.append("UNSUPPORTED_CLUSTER")
    if isinstance(spec.get("predicted_aa"), str) and len(spec["predicted_aa"].strip()) != 1:
        errors.append("INVALID_PREDICTED_AA")
    if isinstance(spec.get("target_codon"), str) and isinstance(
        spec.get("synonym_control_codon"), str
    ):
        if _normalise_codon(spec["target_codon"]) == _normalise_codon(
            spec["synonym_control_codon"]
        ):
            errors.append("TARGET_EQUALS_SYNONYM_CONTROL")
    dataset = spec.get("dataset")
    if not isinstance(dataset, dict):
        errors.append("MISSING_DATASET")
    else:
        for key in ("source", "taxon_filter", "outgroup_filter"):
            if not isinstance(dataset.get(key), str) or not dataset.get(key, "").strip():
                errors.append(f"MISSING_DATASET_{key.upper()}")
    pipeline = spec.get("pipeline")
    if not isinstance(pipeline, list) or not pipeline:
        errors.append("MISSING_PIPELINE")
    else:
        for step in pipeline:
            if not isinstance(step, str) or not step.strip():
                errors.append("INVALID_PIPELINE_STEP")
                break
    null_model = spec.get("null_model")
    if not isinstance(null_model, dict) or not str(null_model.get("description", "")).strip():
        errors.append("MISSING_NULL_MODEL_DESCRIPTION")
    metrics = spec.get("metrics")
    if not isinstance(metrics, dict) or not str(metrics.get("primary", "")).strip() or not str(
        metrics.get("secondary", "")
    ).strip():
        errors.append("MISSING_METRICS")
    thresholds = spec.get("gate_thresholds")
    if not isinstance(thresholds, dict):
        errors.append("MISSING_GATE_THRESHOLDS")
    else:
        if not isinstance(thresholds.get("min_sites"), int) or isinstance(
            thresholds.get("min_sites"), bool
        ) or thresholds.get("min_sites", 0) < 1:
            errors.append("INVALID_MIN_SITES")
        if not _is_number(thresholds.get("enrichment_ratio_min")) or float(
            thresholds.get("enrichment_ratio_min", 0)
        ) <= 0:
            errors.append("INVALID_ENRICHMENT_RATIO_MIN")
        fdr = thresholds.get("fisher_exact_fdr_max")
        if not _is_number(fdr) or float(fdr) <= 0.0 or float(fdr) > 1.0:
            errors.append("INVALID_FISHER_EXACT_FDR_MAX")
        if not isinstance(thresholds.get("trna_or_rf_corroboration"), bool):
            errors.append("INVALID_TRNA_OR_RF_CORROBORATION")
    subgroups = spec.get("subgroups")
    if subgroups is not None and (
        not isinstance(subgroups, list) or not all(isinstance(s, str) for s in subgroups)
    ):
        errors.append("INVALID_SUBGROUPS")
    shift = spec.get("shift")
    if shift is not None and not isinstance(shift, dict):
        errors.append("INVALID_SHIFT_SPEC")
    return errors


def validate_evidence(rows: Sequence[Dict[str, Any]], spec: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    if not rows:
        return ["EMPTY_EVIDENCE"]
    if not isinstance(spec.get("target_codon"), str) or not isinstance(
        spec.get("synonym_control_codon"), str
    ):
        return ["SPEC_CODONS_INVALID"]
    allowed = {
        _normalise_codon(spec["target_codon"]),
        _normalise_codon(spec["synonym_control_codon"]),
    }
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            errors.append(f"ROW_{idx}_NOT_OBJECT")
            continue
        for field in REQUIRED_EVIDENCE_FIELDS:
            if not isinstance(row.get(field), str) or not row.get(field, "").strip():
                errors.append(f"ROW_{idx}_MISSING_{field.upper()}")
        codon = row.get("codon")
        if isinstance(codon, str) and _normalise_codon(codon) not in allowed:
            errors.append(f"ROW_{idx}_UNSUPPORTED_CODON:{codon}")
        homolog = row.get("homolog_aa")
        if isinstance(homolog, str) and len(homolog.strip()) != 1:
            errors.append(f"ROW_{idx}_INVALID_HOMOLOG_AA")
        for bool_field in ("trna_corroborated", "rf_corroborated"):
            if bool_field in row and not isinstance(row[bool_field], (bool, int)):
                errors.append(f"ROW_{idx}_INVALID_{bool_field.upper()}")
        if errors and len(errors) >= 20:
            break
    return errors


def _normalised_rows(spec: Dict[str, Any], rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    target = _normalise_codon(spec["target_codon"])
    predicted_aa = str(spec["predicted_aa"]).strip().upper()
    out: List[Dict[str, Any]] = []
    for idx, row in enumerate(rows):
        codon = _normalise_codon(row["codon"])
        homolog = str(row["homolog_aa"]).strip().upper()
        out.append(
            {
                "site_id": str(row.get("site_id", f"site-{idx}")),
                "codon": codon,
                "homolog_aa": homolog,
                "codon_class": 1 if codon == target else 0,
                "predicted_match": 1 if homolog == predicted_aa else 0,
                "clade": str(row.get("clade", "target")),
                "gene_family": str(row.get("gene_family", "family-0")),
                "source_db": str(row.get("source_db", "unspecified")),
                "trna_corroborated": 1 if bool(row.get("trna_corroborated", False)) else 0,
                "rf_corroborated": 1 if bool(row.get("rf_corroborated", False)) else 0,
            }
        )
    return out


def build_dataset(spec: Dict[str, Any], rows: Sequence[Dict[str, Any]]) -> Dataset:
    errors = validate_spec(spec) + validate_evidence(rows, spec)
    if errors:
        raise SpecError("; ".join(errors))
    normalised = _normalised_rows(spec, rows)
    columns = {
        "site_id": ColumnSpec("site_id", "string"),
        "codon": ColumnSpec("codon", "string"),
        "homolog_aa": ColumnSpec("homolog_aa", "string"),
        "codon_class": ColumnSpec("codon_class", "binary"),
        "predicted_match": ColumnSpec("predicted_match", "binary"),
        "clade": ColumnSpec("clade", "string"),
        "gene_family": ColumnSpec("gene_family", "string"),
        "source_db": ColumnSpec("source_db", "string"),
        "trna_corroborated": ColumnSpec("trna_corroborated", "binary"),
        "rf_corroborated": ColumnSpec("rf_corroborated", "binary"),
    }
    return Dataset(rows=normalised, columns=columns)


def _auto_shift(dataset: Dataset, spec: Dict[str, Any]) -> Optional[ShiftSpec]:
    configured = spec.get("shift")
    if isinstance(configured, dict):
        return ShiftSpec(
            source_filter=dict(configured.get("source_filter", {})),
            target_filter=dict(configured.get("target_filter", {})),
            perturbations=list(configured.get("perturbations", [])),
        )
    counts: Dict[str, int] = {}
    for row in dataset.rows:
        db = row["source_db"]
        if db == "unspecified":
            continue
        counts[db] = counts.get(db, 0) + 1
    eligible = [db for db, count in sorted(counts.items()) if count >= 20]
    if len(eligible) >= 2:
        return ShiftSpec(
            source_filter={"source_db": eligible[0]},
            target_filter={"source_db": eligible[1]},
            perturbations=[],
        )
    return None


def build_conjecture(
    spec: Dict[str, Any],
    dataset: Dataset,
    subgroups: Optional[Sequence[str]] = None,
    shift: Optional[ShiftSpec] = None,
) -> Conjecture:
    thresholds = spec["gate_thresholds"]
    chosen_subgroups = (
        list(subgroups)
        if subgroups is not None
        else list(spec.get("subgroups") or ["gene_family"])
    )
    chosen_shift = shift if shift is not None else _auto_shift(dataset, spec)
    min_sites = int(thresholds.get("min_sites", 30))
    target_codon = _normalise_codon(spec["target_codon"])
    control_codon = _normalise_codon(spec["synonym_control_codon"])
    predicted_aa = str(spec["predicted_aa"]).strip().upper()
    return Conjecture(
        id=str(spec["conjecture_id"]),
        title=f"Cluster A codon reassignment — {target_codon} decoded as {predicted_aa}",
        claim=(
            f"{target_codon} sites show enriched alignment to {predicted_aa} "
            f"relative to synonym control {control_codon}."
        ),
        target="predicted_match",
        features=[FieldRequirement("codon_class", "binary", "numeric")],
        pipeline=LinearRiskPipeline(["codon_class"], target="predicted_match"),
        subgroups=chosen_subgroups,
        entities=["site_id"],
        direction="higher_score_higher_risk",
        time_col=None,
        shift=chosen_shift,
        min_subgroup_n=int(thresholds.get("min_subgroup_n", max(5, min_sites // 2))),
        max_shift_drop=float(thresholds.get("max_shift_drop", 0.10)),
        min_shift_score=float(thresholds.get("min_shift_score", 0.60)),
        max_repeat_se=float(thresholds.get("max_repeat_se", 0.02)),
        replay_seeds=tuple(int(s) for s in thresholds.get("replay_seeds", (11, 29, 47))),
        null_permutations=int(thresholds.get("null_permutations", 24)),
        null_seed=int(thresholds.get("null_seed", 2026)),
        cv_folds=int(thresholds.get("cv_folds", 3)),
        shift_seed=int(thresholds.get("shift_seed", 31415)),
    )


def _fisher_one_sided(a: int, b: int, c: int, d: int) -> float:
    n1 = a + b
    n2 = c + d
    m1 = a + c
    total = n1 + n2
    if total == 0:
        return 1.0
    denominator = math.comb(total, m1)
    lo = max(0, m1 - n2)
    hi = min(n1, m1)
    if a < lo or a > hi:
        return 1.0
    p = 0.0
    for k in range(a, hi + 1):
        p += math.comb(n1, k) * math.comb(n2, m1 - k) / denominator
    return min(1.0, max(0.0, p))


def compute_enrichment(spec: Dict[str, Any], rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    normalised = _normalised_rows(spec, rows)
    a = sum(1 for r in normalised if r["codon_class"] == 1 and r["predicted_match"] == 1)
    b = sum(1 for r in normalised if r["codon_class"] == 1 and r["predicted_match"] == 0)
    c = sum(1 for r in normalised if r["codon_class"] == 0 and r["predicted_match"] == 1)
    d = sum(1 for r in normalised if r["codon_class"] == 0 and r["predicted_match"] == 0)
    n_target = a + b
    n_control = c + d
    target_rate = (a / n_target) if n_target else None
    control_rate = (c / n_control) if n_control else None
    if target_rate is None or control_rate is None:
        ratio = None
    elif control_rate == 0.0:
        ratio = None if target_rate == 0.0 else float("inf")
    else:
        ratio = target_rate / control_rate
    p_value = _fisher_one_sided(a, b, c, d) if n_target and n_control else None
    return {
        "counts": {"a_target_match": a, "b_target_other": b, "c_control_match": c, "d_control_other": d},
        "n_target": n_target,
        "n_control": n_control,
        "target_match_rate": target_rate,
        "control_match_rate": control_rate,
        "enrichment_ratio": ratio,
        "fisher_exact_p": p_value,
        "fisher_exact_fdr": p_value,
    }


def _threshold_checks(
    spec: Dict[str, Any], rows: Sequence[Dict[str, Any]], enrichment: Dict[str, Any]
) -> List[Dict[str, Any]]:
    thresholds = spec["gate_thresholds"]
    checks: List[Dict[str, Any]] = []
    total = len(rows)
    min_sites = int(thresholds["min_sites"])
    checks.append(
        {
            "check": "min_sites",
            "status": PASS if total >= min_sites else FALSIFIED,
            "observed": total,
            "threshold": min_sites,
        }
    )
    ratio_min = float(thresholds["enrichment_ratio_min"])
    ratio = enrichment.get("enrichment_ratio")
    if ratio is None:
        ratio_status = UNMEASURED
        ratio_observed = None
    else:
        ratio_observed = ratio if math.isfinite(ratio) else None
        ratio_status = PASS if ratio >= ratio_min else FALSIFIED
    checks.append(
        {
            "check": "enrichment_ratio_min",
            "status": ratio_status,
            "observed": ratio_observed,
            "threshold": ratio_min,
        }
    )
    fdr_max = float(thresholds["fisher_exact_fdr_max"])
    p_value = enrichment.get("fisher_exact_p")
    if p_value is None:
        fdr_status = UNMEASURED
    else:
        fdr_status = PASS if p_value <= fdr_max else FALSIFIED
    checks.append(
        {
            "check": "fisher_exact_fdr_max",
            "status": fdr_status,
            "observed": p_value,
            "threshold": fdr_max,
        }
    )
    corroboration_required = bool(thresholds["trna_or_rf_corroboration"])
    corroborated = any(
        bool(row.get("trna_corroborated", False)) or bool(row.get("rf_corroborated", False))
        for row in rows
    )
    checks.append(
        {
            "check": "trna_or_rf_corroboration",
            "status": PASS if (not corroboration_required or corroborated) else FALSIFIED,
            "observed": corroborated,
            "threshold": corroboration_required,
        }
    )
    return checks


def _combine_verdict(gate_results: Sequence[Dict[str, Any]], checks: Sequence[Dict[str, Any]]) -> str:
    gate_verdict = aggregate_verdict(gate_results)
    check_statuses = [c.get("status") for c in checks]
    if gate_verdict == FALSIFIED or any(s == FALSIFIED for s in check_statuses):
        return FALSIFIED
    if gate_verdict == "HOLD" or any(s != PASS for s in check_statuses):
        return "HOLD"
    return PASS


def run_codon_spec(
    spec: Dict[str, Any], evidence_rows: Sequence[Dict[str, Any]]
) -> Dict[str, Any]:
    errors = validate_spec(spec) + validate_evidence(evidence_rows, spec)
    if errors:
        raise SpecError("; ".join(errors))
    dataset = build_dataset(spec, evidence_rows)
    conjecture = build_conjecture(spec, dataset)
    gate_results = run_all_gates(conjecture, dataset)
    gate_dicts = [g.to_dict() for g in gate_results]
    enrichment = compute_enrichment(spec, evidence_rows)
    mandatory_checks = _threshold_checks(spec, evidence_rows, enrichment)
    overall = _combine_verdict(gate_dicts, mandatory_checks)
    return {
        "suite_id": "SPEC",
        "conjecture_id": conjecture.id,
        "title": conjecture.title,
        "claim": conjecture.claim,
        "conjecture_spec": conjecture.spec_dict(),
        "dataset_sha256": dataset.sha256(),
        "conjecture_sha256": sha256_obj(conjecture.spec_dict()),
        "gate_results": gate_dicts,
        "mandatory_checks": mandatory_checks,
        "enrichment": enrichment,
        "aggregate_gate_verdict": aggregate_verdict(gate_dicts),
        "overall_verdict": overall,
        "dataset_rows": len(dataset.rows),
    }
