"""Tests for the parameterized Cluster A codon-reassignment spec adapter."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from falsification_bench.dossier import build_receipt, verify_receipt
from falsification_bench.gates import FALSIFIED, PASS, UNMEASURED, GateResult
from falsification_bench.spec_adapter import (
    SpecError,
    compute_enrichment,
    load_spec,
    run_codon_spec,
    validate_evidence,
    validate_spec,
)


@contextmanager
def _temp_workspace():
    with tempfile.TemporaryDirectory(prefix="falsification_spec_test_") as d:
        yield Path(d)


def valid_spec(**overrides):
    spec = {
        "spec_version": "1.0",
        "conjecture_id": "genome-gazing/193",
        "cluster": "codon_reassignment",
        "target_codon": "UAG",
        "predicted_aa": "E",
        "synonym_control_codon": "GAA",
        "dataset": {
            "source": "RefSeq | GenBank",
            "taxon_filter": "taxid:12345",
            "outgroup_filter": "taxid:54321",
        },
        "pipeline": [
            "call_orfs: Prodigal / Pyrodigal",
            "align_homologs: DIAMOND blastp against UniRef90",
            "detect_trna: tRNAscan-SE",
            "check_release_factors: HMMER prfA/prfB",
        ],
        "null_model": {"description": "Synonym-control codon match distribution"},
        "metrics": {
            "primary": "enrichment_ratio",
            "secondary": "orf_length_recovery_ratio",
        },
        "gate_thresholds": {
            "min_sites": 30,
            "enrichment_ratio_min": 3.0,
            "fisher_exact_fdr_max": 1e-4,
            "trna_or_rf_corroboration": True,
            "min_subgroup_n": 15,
            "null_permutations": 12,
        },
    }
    spec.update(overrides)
    return spec


def make_evidence(target_match=18, control_match=3, source_dbs=("RefSeq", "GenBank"), corroborated=True):
    rows = []
    idx = 0
    for db in source_dbs:
        for family in ("F0", "F1", "F2"):
            for codon, matches, prefix in (
                ("UAG", target_match, "target"),
                ("GAA", control_match, "control"),
            ):
                for j in range(20):
                    rows.append(
                        {
                            "site_id": f"site-{idx}",
                            "codon": codon,
                            "homolog_aa": "E" if j < matches else "A",
                            "clade": "taxon" if idx % 2 == 0 else "outgroup",
                            "gene_family": family,
                            "source_db": db,
                            "trna_corroborated": bool(corroborated and prefix == "target"),
                            "rf_corroborated": False,
                        }
                    )
                    idx += 1
    return rows


def test_validate_spec_accepts_template():
    assert validate_spec(valid_spec()) == []


def test_validate_spec_reports_missing_fields():
    spec = valid_spec()
    spec.pop("pipeline")
    spec["target_codon"] = "GAA"
    spec["synonym_control_codon"] = "GAA"
    errors = validate_spec(spec)
    assert "MISSING_PIPELINE" in errors
    assert "TARGET_EQUALS_SYNONYM_CONTROL" in errors


def test_load_spec_json_roundtrip():
    with _temp_workspace() as tmp:
        path = tmp / "spec.json"
        path.write_text(json.dumps(valid_spec()), encoding="utf-8")
        assert load_spec(path)["conjecture_id"] == "genome-gazing/193"


def test_validate_evidence_rejects_unsupported_codon():
    rows = make_evidence()
    rows[0]["codon"] = "UUU"
    errors = validate_evidence(rows, valid_spec())
    assert any("UNSUPPORTED_CODON" in e for e in errors)


def test_codon_spec_passes_all_gates_and_thresholds():
    spec = valid_spec()
    rows = make_evidence()
    result = run_codon_spec(spec, rows)
    assert result["overall_verdict"] == PASS
    assert len(result["gate_results"]) == 5
    assert all(g["status"] == PASS for g in result["gate_results"])
    assert all(c["status"] == PASS for c in result["mandatory_checks"])
    enrichment = result["enrichment"]
    assert enrichment["enrichment_ratio"] > 3.0
    assert enrichment["fisher_exact_p"] < 1e-4
    receipt = build_receipt(result)
    ok, errors = verify_receipt(receipt)
    assert ok, errors
    assert receipt["body"]["dossier_verdict"] == PASS
    assert receipt["body"]["authority"] == "NONE"
    assert receipt["body"]["mandatory_checks"]


def test_low_enrichment_negative_evidence_is_falsified():
    spec = valid_spec()
    rows = make_evidence(target_match=3, control_match=3)
    result = run_codon_spec(spec, rows)
    assert result["overall_verdict"] == FALSIFIED
    checks = {c["check"]: c["status"] for c in result["mandatory_checks"]}
    assert checks["enrichment_ratio_min"] == FALSIFIED
    assert checks["fisher_exact_fdr_max"] == FALSIFIED
    receipt = build_receipt(result)
    assert receipt["body"]["dossier_verdict"] == FALSIFIED
    assert receipt["body"]["verdict"] == "FAIL"
    assert "badge_url" not in receipt


def test_missing_corroboration_falsifies_mandatory_check():
    spec = valid_spec()
    rows = make_evidence(corroborated=False)
    result = run_codon_spec(spec, rows)
    checks = {c["check"]: c["status"] for c in result["mandatory_checks"]}
    assert checks["trna_or_rf_corroboration"] == FALSIFIED
    assert result["overall_verdict"] == FALSIFIED


def test_single_source_database_makes_shift_unmeasured_and_holds():
    spec = valid_spec()
    rows = make_evidence(source_dbs=("RefSeq",))
    result = run_codon_spec(spec, rows)
    gates = {g["gate"]: g["status"] for g in result["gate_results"]}
    assert gates["G3"] == UNMEASURED
    assert result["aggregate_gate_verdict"] == "HOLD"
    assert result["overall_verdict"] == "HOLD"
    receipt = build_receipt(result)
    assert receipt["body"]["dossier_verdict"] == "HOLD"
    assert receipt["body"]["verdict"] == "HOLD"
    assert verify_receipt(receipt)[0] is True


def test_mandatory_check_failure_blocks_receipt_pass_even_with_five_pass_gates():
    gates = [
        GateResult(
            gate=f"G{i}",
            name=f"Gate {i}",
            status=PASS,
            metric="m",
            observed=1.0,
            threshold=0.5,
            counterexample={},
            details={},
        ).to_dict()
        for i in range(1, 6)
    ]
    evaluation = {
        "suite_id": "SPEC",
        "title": "hard check monotonicity",
        "claim": "all gates pass but a mandatory evidence check fails",
        "dataset_sha256": "b" * 64,
        "gate_results": gates,
        "mandatory_checks": [
            {
                "check": "enrichment_ratio_min",
                "status": FALSIFIED,
                "observed": 1.0,
                "threshold": 3.0,
            }
        ],
    }
    receipt = build_receipt(evaluation)
    assert receipt["body"]["dossier_verdict"] == FALSIFIED
    assert receipt["body"]["verdict"] == "FAIL"
    assert receipt["body"]["readiness"] is False
    assert "badge_url" not in receipt
    ok, errors = verify_receipt(receipt)
    assert ok, errors


def test_compute_enrichment_counts_are_consistent():
    result = compute_enrichment(valid_spec(), make_evidence(target_match=18, control_match=3))
    assert result["n_target"] == 120
    assert result["n_control"] == 120
    assert result["counts"]["a_target_match"] == 108
    assert result["counts"]["c_control_match"] == 18


def test_cli_run_spec_end_to_end():
    with _temp_workspace() as tmp:
        spec_path = tmp / "spec.json"
        evidence_path = tmp / "evidence.json"
        out_path = tmp / "spec_report.html"
        receipts_path = tmp / "spec_receipts.json"
        spec_path.write_text(json.dumps(valid_spec()), encoding="utf-8")
        evidence_path.write_text(json.dumps(make_evidence()), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "falsification_bench.cli",
                "run-spec",
                "--spec",
                str(spec_path),
                "--evidence",
                str(evidence_path),
                "--out",
                str(out_path),
                "--receipts-out",
                str(receipts_path),
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
        summary = json.loads(proc.stdout)
        assert summary["dossier_verdict"] == PASS
        assert summary["receipt_verification"] is True
        bundle = json.loads(receipts_path.read_text(encoding="utf-8"))
        assert len(bundle["receipts"]) == 1
        assert verify_receipt(bundle["receipts"][0])[0] is True
        assert out_path.exists()
