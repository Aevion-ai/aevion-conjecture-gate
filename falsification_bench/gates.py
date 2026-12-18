"""Five deterministic adversarial falsification gates."""
from __future__ import annotations

import hashlib
import json
import math
import random
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

PASS = "PASS"
FALSIFIED = "FALSIFIED"
UNMEASURED = "UNMEASURED"

MANDATORY_GATES = ("G1", "G2", "G3", "G4", "G5")
GATE_NAMES = {
    "G1": "Schema & Grounding Gate",
    "G2": "Shuffled-Label Null Gate",
    "G3": "Domain-Shift Stress Gate",
    "G4": "Subgroup & Confounder Invariance Gate",
    "G5": "Independent Replay & Determinism Gate",
}


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_obj(obj: Any) -> str:
    return sha256_bytes(canonical_json(obj))


@dataclass(frozen=True)
class ColumnSpec:
    name: str
    dtype: str
    derived_from_target: bool = False
    derivation: Optional[str] = None


@dataclass
class Dataset:
    rows: List[Dict[str, Any]]
    columns: Dict[str, ColumnSpec]

    def sha256(self) -> str:
        payload = {
            "columns": [
                {
                    "name": c.name,
                    "dtype": c.dtype,
                    "derived_from_target": c.derived_from_target,
                    "derivation": c.derivation,
                }
                for c in sorted(self.columns.values(), key=lambda c: c.name)
            ],
            "rows": self.rows,
        }
        return sha256_obj(payload)


@dataclass(frozen=True)
class FieldRequirement:
    name: str
    expected_dtype: str = "numeric"
    operation: str = "numeric"


@dataclass
class ShiftSpec:
    source_filter: Dict[str, Any] = field(default_factory=dict)
    target_filter: Dict[str, Any] = field(default_factory=dict)
    perturbations: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class Conjecture:
    id: str
    title: str
    claim: str
    target: str
    features: List[FieldRequirement]
    pipeline: Any
    subgroups: List[str] = field(default_factory=list)
    entities: List[str] = field(default_factory=list)
    direction: str = "higher_score_higher_risk"
    time_col: Optional[str] = None
    shift: Optional[ShiftSpec] = None
    min_subgroup_n: int = 20
    max_shift_drop: float = 0.10
    min_shift_score: float = 0.60
    max_repeat_se: float = 0.02
    replay_seeds: Tuple[int, ...] = (11, 29, 47)
    null_permutations: int = 24
    null_seed: int = 2026
    cv_folds: int = 3
    shift_seed: int = 31415

    def spec_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "claim": self.claim,
            "target": self.target,
            "time_col": self.time_col,
            "features": [
                {"name": f.name, "expected_dtype": f.expected_dtype, "operation": f.operation}
                for f in self.features
            ],
            "subgroups": list(self.subgroups),
            "entities": list(self.entities),
            "direction": self.direction,
            "shift": (
                {
                    "source_filter": self.shift.source_filter,
                    "target_filter": self.shift.target_filter,
                    "perturbations": self.shift.perturbations,
                }
                if self.shift is not None
                else None
            ),
            "thresholds": {
                "min_subgroup_n": self.min_subgroup_n,
                "max_shift_drop": self.max_shift_drop,
                "min_shift_score": self.min_shift_score,
                "max_repeat_se": self.max_repeat_se,
            },
            "replay_seeds": list(self.replay_seeds),
            "null_permutations": self.null_permutations,
            "null_seed": self.null_seed,
            "cv_folds": self.cv_folds,
            "shift_seed": self.shift_seed,
        }


@dataclass
class GateResult:
    gate: str
    name: str
    status: str
    metric: str
    observed: Optional[float]
    threshold: Optional[float]
    counterexample: Dict[str, Any]
    details: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "gate": self.gate,
            "name": self.name,
            "status": self.status,
            "metric": self.metric,
            "observed": self.observed,
            "threshold": self.threshold,
            "counterexample": self.counterexample,
            "details": self.details,
        }


class LinearRiskPipeline:
    """Deterministic pure-Python linear risk scorer.

    Fits feature weights by covariance with the binary event target on the
    training rows, then ranks evaluation rows. No external dependencies.
    """

    def __init__(self, features: Sequence[str], l2: float = 0.01, target: str = "target"):
        self.features = list(features)
        self.l2 = float(l2)
        self.target = target

    def fit_predict(
        self,
        train_rows: Sequence[Dict[str, Any]],
        eval_rows: Sequence[Dict[str, Any]],
        seed: int = 0,
    ) -> List[float]:
        if not train_rows:
            raise ValueError("empty training rows")
        ys = [float(r[self.target]) for r in train_rows]
        y_mean = sum(ys) / len(ys)
        y_var = sum((y - y_mean) ** 2 for y in ys) / max(1, len(ys) - 1)
        weights: List[float] = []
        centering: List[float] = []
        for feat in self.features:
            vals = [float(r[feat]) for r in train_rows]
            x_mean = sum(vals) / len(vals)
            x_var = sum((x - x_mean) ** 2 for x in vals) / max(1, len(vals) - 1)
            cov = sum((x - x_mean) * (y - y_mean) for x, y in zip(vals, ys)) / max(1, len(vals) - 1)
            if y_var <= 0.0 or x_var <= 0.0:
                weight = 0.0
            else:
                weight = cov / (x_var + self.l2)
            weights.append(weight)
            centering.append(x_mean)
        scores: List[float] = []
        for row in eval_rows:
            score = 0.0
            for feat, w, mean in zip(self.features, weights, centering):
                val = row.get(feat)
                if val is None or (isinstance(val, float) and math.isnan(val)):
                    val = mean
                score += w * (float(val) - mean)
            scores.append(score)
        return scores


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _missing(value: Any) -> bool:
    return value is None or (isinstance(value, float) and math.isnan(value)) or value == ""


def _infer_dtype(values: Sequence[Any]) -> str:
    nonmissing = [v for v in values if not _missing(v)]
    if not nonmissing:
        return "empty"
    if all(isinstance(v, bool) for v in nonmissing):
        return "binary"
    if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in nonmissing):
        if all(float(v) in (0.0, 1.0) for v in nonmissing):
            return "binary"
        return "numeric"
    if all(isinstance(v, str) for v in nonmissing):
        return "string"
    return "mixed"


def _dtype_compatible(expected: str, actual: str) -> bool:
    if expected == actual:
        return True
    if expected == "numeric" and actual in ("numeric", "binary"):
        return True
    if expected == "categorical" and actual in ("string", "binary", "numeric"):
        return True
    return False


def _distinct_count(values: Sequence[Any]) -> int:
    distinct = set()
    for v in values:
        if _missing(v):
            continue
        if isinstance(v, float):
            distinct.add(round(v, 12))
        else:
            distinct.add(v)
    return len(distinct)


def _ranking_metric(
    rows: Sequence[Dict[str, Any]],
    scores: Sequence[float],
    target: str,
    time_col: Optional[str],
) -> Optional[float]:
    n = len(rows)
    if n == 0 or len(scores) != n:
        return None
    if any(not math.isfinite(float(s)) for s in scores):
        return None
    if time_col is None:
        return _auc(rows, scores, target)
    return _cindex(rows, scores, target, time_col)


def _auc(rows: Sequence[Dict[str, Any]], scores: Sequence[float], target: str) -> Optional[float]:
    positives = []
    negatives = []
    for row, score in zip(rows, scores):
        y = row.get(target)
        if _missing(y):
            continue
        if int(y) == 1:
            positives.append(float(score))
        else:
            negatives.append(float(score))
    if not positives or not negatives:
        return None
    wins = 0.0
    for p in positives:
        for q in negatives:
            if p > q:
                wins += 1.0
            elif p == q:
                wins += 0.5
    return wins / (len(positives) * len(negatives))


def _cindex(
    rows: Sequence[Dict[str, Any]],
    scores: Sequence[float],
    event_col: str,
    time_col: str,
) -> Optional[float]:
    comparable = 0
    concordant = 0.0
    n = len(rows)
    for i in range(n):
        ti = rows[i].get(time_col)
        ei = rows[i].get(event_col)
        if _missing(ti) or _missing(ei) or int(ei) != 1:
            continue
        ti = float(ti)
        si = float(scores[i])
        for j in range(n):
            if i == j:
                continue
            tj = rows[j].get(time_col)
            if _missing(tj):
                continue
            tj = float(tj)
            if ti < tj:
                comparable += 1
                sj = float(scores[j])
                if si > sj:
                    concordant += 1.0
                elif si == sj:
                    concordant += 0.5
    if comparable == 0:
        return None
    return concordant / comparable


def _folds(n: int, k: int, seed: int) -> List[Tuple[List[int], List[int]]]:
    if k < 2:
        raise ValueError("cv_folds must be >= 2")
    if n < k:
        raise ValueError("not enough rows for requested folds")
    indices = list(range(n))
    random.Random(seed).shuffle(indices)
    buckets = [indices[i::k] for i in range(k)]
    out: List[Tuple[List[int], List[int]]] = []
    for i in range(k):
        eval_idx = buckets[i]
        train_idx = [idx for j, bucket in enumerate(buckets) if j != i for idx in bucket]
        out.append((train_idx, eval_idx))
    return out


def _cv_predict(
    conjecture: Conjecture,
    dataset: Dataset,
    seed: int,
    rows: Optional[List[Dict[str, Any]]] = None,
    target: Optional[str] = None,
) -> List[float]:
    use_rows = dataset.rows if rows is None else rows
    target_col = target or conjecture.target
    n = len(use_rows)
    predictions: List[Optional[float]] = [None] * n
    for train_idx, eval_idx in _folds(n, conjecture.cv_folds, seed):
        train_rows = [use_rows[i] for i in train_idx]
        eval_rows = [use_rows[i] for i in eval_idx]
        scores = list(conjecture.pipeline.fit_predict(train_rows, eval_rows, seed))
        if len(scores) != len(eval_rows):
            raise ValueError("pipeline returned wrong number of predictions")
        for idx, score in zip(eval_idx, scores):
            predictions[idx] = float(score)
    out: List[float] = []
    for p in predictions:
        if p is None:
            raise ValueError("missing cross-validation prediction")
        out.append(p)
    return out


def _metric_from_predictions(
    conjecture: Conjecture,
    rows: Sequence[Dict[str, Any]],
    predictions: Sequence[float],
    target: Optional[str] = None,
) -> Optional[float]:
    return _ranking_metric(
        rows,
        predictions,
        target or conjecture.target,
        conjecture.time_col,
    )


def _apply_filter(rows: Sequence[Dict[str, Any]], filters: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        row
        for row in rows
        if all(row.get(col) == val for col, val in filters.items())
    ]


def _direction_ok(score: float, direction: str) -> bool:
    if direction == "lower_score_higher_risk":
        return score < 0.5
    return score > 0.5


# ---------------------------------------------------------------------------
# Gates
# ---------------------------------------------------------------------------

def run_gate1_schema(conjecture: Conjecture, dataset: Dataset) -> GateResult:
    violations: List[Dict[str, Any]] = []

    for req in conjecture.features:
        spec = dataset.columns.get(req.name)
        if spec is None:
            violations.append({"reason": "MISSING_FIELD", "field": req.name})
            continue
        values = [row.get(req.name) for row in dataset.rows]
        actual = _infer_dtype(values)
        distinct = _distinct_count(values)
        if spec.dtype != actual and not _dtype_compatible(spec.dtype, actual):
            violations.append(
                {
                    "reason": "DECLARED_DTYPE_MISMATCH",
                    "field": req.name,
                    "declared_dtype": spec.dtype,
                    "observed_dtype": actual,
                }
            )
        if not _dtype_compatible(req.expected_dtype, actual) or not _dtype_compatible(
            req.expected_dtype, spec.dtype
        ):
            violations.append(
                {
                    "reason": "DTYPE_MISMATCH",
                    "field": req.name,
                    "expected_dtype": req.expected_dtype,
                    "observed_dtype": actual,
                    "declared_dtype": spec.dtype,
                }
            )
        string_ops = {"regex", "regex_string_match", "string_match", "substring", "string"}
        if req.operation in string_ops and actual != "string":
            violations.append(
                {
                    "reason": "OPERATION_TYPE_MISMATCH",
                    "field": req.name,
                    "operation": req.operation,
                    "expected_dtype": "string",
                    "observed_dtype": actual,
                }
            )
        if distinct < 2:
            violations.append(
                {
                    "reason": "CONSTANT_FIELD",
                    "field": req.name,
                    "distinct_values": distinct,
                    "observed_dtype": actual,
                }
            )

    target_spec = dataset.columns.get(conjecture.target)
    if target_spec is None:
        violations.append({"reason": "MISSING_TARGET", "field": conjecture.target})
    else:
        target_values = [row.get(conjecture.target) for row in dataset.rows]
        target_actual = _infer_dtype(target_values)
        if target_actual != "binary" or _distinct_count(target_values) < 2:
            violations.append(
                {
                    "reason": "INVALID_TARGET",
                    "field": conjecture.target,
                    "observed_dtype": target_actual,
                    "distinct_values": _distinct_count(target_values),
                }
            )

    if conjecture.time_col is not None:
        if conjecture.time_col not in dataset.columns:
            violations.append({"reason": "MISSING_TIME_COLUMN", "field": conjecture.time_col})
        else:
            vals = [row.get(conjecture.time_col) for row in dataset.rows]
            if _infer_dtype(vals) != "numeric" or _distinct_count(vals) < 2:
                violations.append(
                    {
                        "reason": "INVALID_TIME_COLUMN",
                        "field": conjecture.time_col,
                        "observed_dtype": _infer_dtype(vals),
                    }
                )

    for group in conjecture.subgroups:
        if group not in dataset.columns:
            violations.append({"reason": "MISSING_SUBGROUP", "field": group})
        else:
            vals = [row.get(group) for row in dataset.rows]
            if _distinct_count(vals) < 2:
                violations.append(
                    {
                        "reason": "CONSTANT_SUBGROUP",
                        "field": group,
                        "distinct_values": _distinct_count(vals),
                    }
                )

    for entity in conjecture.entities:
        if entity not in dataset.columns:
            violations.append({"reason": "MISSING_ENTITY", "field": entity})

    status = PASS if not violations else FALSIFIED
    return GateResult(
        gate="G1",
        name=GATE_NAMES["G1"],
        status=status,
        metric="schema_violations",
        observed=float(len(violations)),
        threshold=0.0,
        counterexample=violations[0] if violations else {},
        details={"violations": violations, "rows": len(dataset.rows)},
    )


def run_gate2_shuffle(conjecture: Conjecture, dataset: Dataset) -> GateResult:
    n = len(dataset.rows)
    if n < 10 or conjecture.null_permutations < 2:
        return GateResult(
            gate="G2",
            name=GATE_NAMES["G2"],
            status=UNMEASURED,
            metric="null_score",
            observed=None,
            threshold=None,
            counterexample={"reason": "INSUFFICIENT_DATA_OR_PERMUTATIONS"},
            details={"rows": n, "permutations": conjecture.null_permutations},
        )
    derived = [
        col
        for col in dataset.columns.values()
        if col.derived_from_target
    ]
    for col in derived:
        if col.derivation != "copy_target":
            return GateResult(
                gate="G2",
                name=GATE_NAMES["G2"],
                status=UNMEASURED,
                metric="null_score",
                observed=None,
                threshold=None,
                counterexample={"reason": "UNSUPPORTED_DERIVATION", "field": col.name},
                details={},
            )
    null_scores: List[float] = []
    for p in range(conjecture.null_permutations):
        perm_seed = conjecture.null_seed + 1009 * p
        rng = random.Random(perm_seed)
        perm_target = [row.get(conjecture.target) for row in dataset.rows]
        rng.shuffle(perm_target)
        shuffled_rows = [dict(row) for row in dataset.rows]
        for row, y in zip(shuffled_rows, perm_target):
            row[conjecture.target] = y
            for col in derived:
                row[col.name] = y
        try:
            predictions = _cv_predict(
                conjecture,
                dataset,
                seed=perm_seed,
                rows=shuffled_rows,
                target=conjecture.target,
            )
            score = _metric_from_predictions(
                conjecture, shuffled_rows, predictions, target=conjecture.target
            )
        except Exception as exc:  # fail closed
            return GateResult(
                gate="G2",
                name=GATE_NAMES["G2"],
                status=UNMEASURED,
                metric="null_score",
                observed=None,
                threshold=None,
                counterexample={"reason": "PIPELINE_OR_METRIC_ERROR", "error": str(exc)},
                details={"permutation": p, "seed": perm_seed},
            )
        if score is None:
            return GateResult(
                gate="G2",
                name=GATE_NAMES["G2"],
                status=UNMEASURED,
                metric="null_score",
                observed=None,
                threshold=None,
                counterexample={"reason": "UNDEFINED_NULL_METRIC", "permutation": p},
                details={},
            )
        null_scores.append(float(score))

    mean_null = sum(null_scores) / len(null_scores)
    if len(null_scores) > 1:
        mean = mean_null
        var = sum((s - mean) ** 2 for s in null_scores) / (len(null_scores) - 1)
        sample_se = math.sqrt(var) / math.sqrt(len(null_scores))
    else:
        sample_se = 0.0
    theoretical_se = 0.5 / math.sqrt(n)
    se = max(sample_se, theoretical_se)
    cutoff = 0.5 + 3.0 * se
    status = FALSIFIED if mean_null > cutoff else PASS
    counterexample: Dict[str, Any] = {}
    if status == FALSIFIED:
        counterexample = {
            "reason": "NULL_SCORE_ABOVE_CUTOFF",
            "null_score": mean_null,
            "null_se": se,
            "threshold": cutoff,
            "null_permutations": len(null_scores),
            "null_seed": conjecture.null_seed,
        }
    return GateResult(
        gate="G2",
        name=GATE_NAMES["G2"],
        status=status,
        metric="null_score",
        observed=mean_null,
        threshold=cutoff,
        counterexample=counterexample,
        details={
            "null_mean": mean_null,
            "null_se": se,
            "sample_se": sample_se,
            "theoretical_se": theoretical_se,
            "cutoff": cutoff,
            "null_permutations": len(null_scores),
            "null_seed": conjecture.null_seed,
            "null_scores": null_scores,
        },
    )


def _apply_perturbations(
    rows: Sequence[Dict[str, Any]], perturbations: Sequence[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    out = [dict(row) for row in rows]
    for perturbation in perturbations:
        kind = perturbation.get("kind")
        column = perturbation.get("column")
        if kind == "set_constant":
            for row in out:
                row[column] = perturbation.get("value")
        elif kind == "add":
            delta = float(perturbation.get("delta", 0.0))
            for row in out:
                val = row.get(column)
                row[column] = None if val is None else float(val) + delta
        elif kind == "multiply":
            factor = float(perturbation.get("factor", 1.0))
            for row in out:
                val = row.get(column)
                row[column] = None if val is None else float(val) * factor
        else:
            raise ValueError(f"unsupported perturbation kind: {kind}")
    return out


def run_gate3_shift(conjecture: Conjecture, dataset: Dataset) -> GateResult:
    if conjecture.shift is None:
        return GateResult(
            gate="G3",
            name=GATE_NAMES["G3"],
            status=UNMEASURED,
            metric="shift_drop",
            observed=None,
            threshold=conjecture.max_shift_drop,
            counterexample={"reason": "NO_SHIFT_SPEC"},
            details={},
        )
    source = _apply_filter(dataset.rows, conjecture.shift.source_filter)
    target = _apply_filter(dataset.rows, conjecture.shift.target_filter)
    if len(source) < 20 or len(target) < 10:
        return GateResult(
            gate="G3",
            name=GATE_NAMES["G3"],
            status=UNMEASURED,
            metric="shift_drop",
            observed=None,
            threshold=conjecture.max_shift_drop,
            counterexample={
                "reason": "INSUFFICIENT_SHIFT_ROWS",
                "source_rows": len(source),
                "target_rows": len(target),
            },
            details={"source_rows": len(source), "target_rows": len(target)},
        )
    try:
        indices = list(range(len(source)))
        random.Random(conjecture.shift_seed).shuffle(indices)
        n_train = max(10, int(0.7 * len(source)))
        train_rows = [source[i] for i in indices[:n_train]]
        holdout_rows = [source[i] for i in indices[n_train:]]
        baseline_preds = list(
            conjecture.pipeline.fit_predict(train_rows, holdout_rows, conjecture.shift_seed)
        )
        baseline_score = _metric_from_predictions(conjecture, holdout_rows, baseline_preds)
        shifted_target = _apply_perturbations(target, conjecture.shift.perturbations)
        shifted_preds = list(
            conjecture.pipeline.fit_predict(
                train_rows, shifted_target, conjecture.shift_seed + 1
            )
        )
        shifted_score = _metric_from_predictions(conjecture, shifted_target, shifted_preds)
    except Exception as exc:
        return GateResult(
            gate="G3",
            name=GATE_NAMES["G3"],
            status=UNMEASURED,
            metric="shift_drop",
            observed=None,
            threshold=conjecture.max_shift_drop,
            counterexample={"reason": "SHIFT_EVALUATION_ERROR", "error": str(exc)},
            details={},
        )
    if baseline_score is None or shifted_score is None:
        return GateResult(
            gate="G3",
            name=GATE_NAMES["G3"],
            status=UNMEASURED,
            metric="shift_drop",
            observed=None,
            threshold=conjecture.max_shift_drop,
            counterexample={
                "reason": "UNDEFINED_SHIFT_METRIC",
                "baseline_score": baseline_score,
                "shifted_score": shifted_score,
            },
            details={},
        )
    drop = baseline_score - shifted_score
    failed = drop > conjecture.max_shift_drop or shifted_score < conjecture.min_shift_score
    status = FALSIFIED if failed else PASS
    counterexample: Dict[str, Any] = {}
    if failed:
        counterexample = {
            "reason": "DOMAIN_SHIFT_COLLAPSE",
            "baseline_score": baseline_score,
            "shifted_score": shifted_score,
            "shift_drop": drop,
            "max_shift_drop": conjecture.max_shift_drop,
            "min_shift_score": conjecture.min_shift_score,
            "source_filter": conjecture.shift.source_filter,
            "target_filter": conjecture.shift.target_filter,
            "perturbations": conjecture.shift.perturbations,
        }
    return GateResult(
        gate="G3",
        name=GATE_NAMES["G3"],
        status=status,
        metric="shift_drop",
        observed=drop,
        threshold=conjecture.max_shift_drop,
        counterexample=counterexample,
        details={
            "baseline_score": baseline_score,
            "shifted_score": shifted_score,
            "shift_drop": drop,
            "source_rows": len(source),
            "target_rows": len(target),
            "min_shift_score": conjecture.min_shift_score,
            "perturbations": conjecture.shift.perturbations,
        },
    )


def run_gate4_subgroups(conjecture: Conjecture, dataset: Dataset) -> GateResult:
    if not conjecture.subgroups:
        return GateResult(
            gate="G4",
            name=GATE_NAMES["G4"],
            status=UNMEASURED,
            metric="min_directional_score",
            observed=None,
            threshold=0.5,
            counterexample={"reason": "NO_SUBGROUPS"},
            details={},
        )
    seed = conjecture.replay_seeds[0] if conjecture.replay_seeds else conjecture.null_seed
    try:
        predictions = _cv_predict(conjecture, dataset, seed=seed)
        pooled_score = _metric_from_predictions(conjecture, dataset.rows, predictions)
    except Exception as exc:
        return GateResult(
            gate="G4",
            name=GATE_NAMES["G4"],
            status=UNMEASURED,
            metric="min_directional_score",
            observed=None,
            threshold=0.5,
            counterexample={"reason": "SUBGROUP_EVALUATION_ERROR", "error": str(exc)},
            details={},
        )
    if pooled_score is None:
        return GateResult(
            gate="G4",
            name=GATE_NAMES["G4"],
            status=UNMEASURED,
            metric="min_directional_score",
            observed=None,
            threshold=0.5,
            counterexample={"reason": "UNDEFINED_POOLED_METRIC"},
            details={},
        )

    violations: List[Dict[str, Any]] = []
    subgroup_entries: List[Dict[str, Any]] = []
    directional_scores: List[float] = []
    if not _direction_ok(pooled_score, conjecture.direction):
        violations.append(
            {
                "reason": "POOLED_DIRECTION_REVERSED",
                "subgroup": None,
                "subgroup_value": None,
                "subgroup_score": pooled_score,
                "direction": conjecture.direction,
            }
        )
    zeros = 0.0 if conjecture.direction != "lower_score_higher_risk" else 1.0
    for col in conjecture.subgroups:
        if col not in dataset.columns:
            return GateResult(
                gate="G4",
                name=GATE_NAMES["G4"],
                status=UNMEASURED,
                metric="min_directional_score",
                observed=None,
                threshold=0.5,
                counterexample={"reason": "MISSING_SUBGROUP", "field": col},
                details={"subgroups": subgroup_entries},
            )
        buckets: Dict[Any, List[int]] = {}
        for idx, row in enumerate(dataset.rows):
            key = row.get(col)
            buckets.setdefault(key, []).append(idx)
        for value, idxs in sorted(buckets.items(), key=lambda kv: str(kv[0])):
            if len(idxs) < conjecture.min_subgroup_n:
                continue
            sub_rows = [dataset.rows[i] for i in idxs]
            sub_scores = [predictions[i] for i in idxs]
            score = _metric_from_predictions(conjecture, sub_rows, sub_scores)
            if score is None:
                continue
            ok = _direction_ok(score, conjecture.direction)
            entry = {
                "subgroup": col,
                "subgroup_value": value,
                "n": len(idxs),
                "subgroup_score": score,
                "direction_ok": ok,
            }
            subgroup_entries.append(entry)
            directional_scores.append(score if conjecture.direction != "lower_score_higher_risk" else 1.0 - score)
            if not ok:
                violations.append(
                    {
                        "reason": "SUBGROUP_DIRECTION_REVERSAL",
                        "subgroup": col,
                        "subgroup_value": value,
                        "n": len(idxs),
                        "subgroup_score": score,
                        "direction": conjecture.direction,
                    }
                )
    if not subgroup_entries:
        return GateResult(
            gate="G4",
            name=GATE_NAMES["G4"],
            status=UNMEASURED,
            metric="min_directional_score",
            observed=None,
            threshold=0.5,
            counterexample={"reason": "NO_POWERED_SUBGROUPS", "min_subgroup_n": conjecture.min_subgroup_n},
            details={"pooled_score": pooled_score, "subgroups": subgroup_entries},
        )
    status = PASS if not violations else FALSIFIED
    observed = min(directional_scores)
    counterexample = violations[0] if violations else {}
    return GateResult(
        gate="G4",
        name=GATE_NAMES["G4"],
        status=status,
        metric="min_directional_score",
        observed=observed,
        threshold=0.5,
        counterexample=counterexample,
        details={
            "pooled_score": pooled_score,
            "subgroups": subgroup_entries,
            "violations": violations,
            "direction": conjecture.direction,
        },
    )


def run_gate5_replay(conjecture: Conjecture, dataset: Dataset) -> GateResult:
    seeds = list(conjecture.replay_seeds)
    if len(seeds) < 2:
        return GateResult(
            gate="G5",
            name=GATE_NAMES["G5"],
            status=UNMEASURED,
            metric="repeat_se",
            observed=None,
            threshold=conjecture.max_repeat_se,
            counterexample={"reason": "INSUFFICIENT_REPLAY_SEEDS"},
            details={},
        )
    hashes: Dict[str, str] = {}
    second_hashes: Dict[str, str] = {}
    scores: List[float] = []
    all_match = True
    first_mismatch: Optional[Dict[str, Any]] = None
    try:
        for seed in seeds:
            run_hashes: List[str] = []
            run_scores: List[float] = []
            for _ in range(2):
                predictions = _cv_predict(conjecture, dataset, seed=seed)
                score = _metric_from_predictions(conjecture, dataset.rows, predictions)
                if score is None:
                    return GateResult(
                        gate="G5",
                        name=GATE_NAMES["G5"],
                        status=UNMEASURED,
                        metric="repeat_se",
                        observed=None,
                        threshold=conjecture.max_repeat_se,
                        counterexample={"reason": "UNDEFINED_REPLAY_METRIC", "seed": seed},
                        details={},
                    )
                artifact = {"seed": seed, "predictions": predictions, "score": score}
                run_hashes.append(sha256_obj(artifact))
                run_scores.append(float(score))
            hashes[str(seed)] = run_hashes[0]
            second_hashes[str(seed)] = run_hashes[1]
            scores.append(run_scores[0])
            if run_hashes[0] != run_hashes[1]:
                all_match = False
                if first_mismatch is None:
                    first_mismatch = {
                        "reason": "HASH_MISMATCH",
                        "seed": seed,
                        "hash_run_1": run_hashes[0],
                        "hash_run_2": run_hashes[1],
                    }
    except Exception as exc:
        return GateResult(
            gate="G5",
            name=GATE_NAMES["G5"],
            status=UNMEASURED,
            metric="repeat_se",
            observed=None,
            threshold=conjecture.max_repeat_se,
            counterexample={"reason": "REPLAY_ERROR", "error": str(exc)},
            details={},
        )

    if len(scores) > 1:
        mean = sum(scores) / len(scores)
        var = sum((s - mean) ** 2 for s in scores) / (len(scores) - 1)
        repeat_se = math.sqrt(var) / math.sqrt(len(scores))
    else:
        repeat_se = 0.0
    failed_hash = not all_match
    failed_se = repeat_se > conjecture.max_repeat_se
    if failed_hash:
        status = FALSIFIED
        counterexample = first_mismatch or {"reason": "HASH_MISMATCH"}
    elif failed_se:
        status = FALSIFIED
        counterexample = {
            "reason": "REPEAT_SE_TOO_HIGH",
            "repeat_se": repeat_se,
            "max_repeat_se": conjecture.max_repeat_se,
            "scores_by_seed": {str(s): v for s, v in zip(seeds, scores)},
        }
    else:
        status = PASS
        counterexample = {}
    return GateResult(
        gate="G5",
        name=GATE_NAMES["G5"],
        status=status,
        metric="repeat_se",
        observed=repeat_se,
        threshold=conjecture.max_repeat_se,
        counterexample=counterexample,
        details={
            "repeat_se": repeat_se,
            "max_repeat_se": conjecture.max_repeat_se,
            "all_hashes_match": all_match,
            "artifact_hashes": hashes,
            "second_run_hashes": second_hashes,
            "scores_by_seed": {str(s): v for s, v in zip(seeds, scores)},
            "seeds": seeds,
        },
    )


def run_all_gates(conjecture: Conjecture, dataset: Dataset) -> List[GateResult]:
    runners: List[Tuple[str, Callable[[Conjecture, Dataset], GateResult]]] = [
        ("G1", run_gate1_schema),
        ("G2", run_gate2_shuffle),
        ("G3", run_gate3_shift),
        ("G4", run_gate4_subgroups),
        ("G5", run_gate5_replay),
    ]
    results: List[GateResult] = []
    for gate_id, runner in runners:
        try:
            result = runner(conjecture, dataset)
        except Exception as exc:  # fail closed: never convert errors to PASS
            result = GateResult(
                gate=gate_id,
                name=GATE_NAMES[gate_id],
                status=UNMEASURED,
                metric="exception",
                observed=None,
                threshold=None,
                counterexample={"reason": "GATE_EXCEPTION", "error": str(exc)},
                details={},
            )
        results.append(result)
    return results


def aggregate_verdict(results: Sequence[GateResult | Dict[str, Any]]) -> str:
    """Strict monotonic aggregation: one FALSIFIED or UNMEASURED blocks PASS."""
    normalised: List[str] = []
    for r in results:
        status = r.status if isinstance(r, GateResult) else r.get("status")
        normalised.append(status)
    if any(s == FALSIFIED for s in normalised):
        return FALSIFIED
    if any(s == UNMEASURED for s in normalised):
        return "HOLD"
    if len(normalised) == len(MANDATORY_GATES) and all(s == PASS for s in normalised):
        return PASS
    return "HOLD"
