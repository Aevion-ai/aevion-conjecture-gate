"""CLI entrypoint for the Aevion Falsification Bench."""
from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from .benchmarks import ingest_novartis_receipt, run_suite, summarize_runs
from .dossier import (
    GENESIS_HASH,
    Ed25519Signer,
    build_receipt,
    render_report,
    seal_receipt,
    verify_receipt,
)
from .gates import PASS
from .spec_adapter import SpecError, load_evidence, load_spec, run_codon_spec


def _load_signer() -> Ed25519Signer:
    encoded = os.environ.get("AEVION_FALSIFICATION_SIGNING_KEY_B64")
    if not encoded:
        return Ed25519Signer()
    try:
        raw = base64.b64decode(encoded.encode("ascii"), validate=True)
    except Exception as exc:
        raise SystemExit(f"invalid AEVION_FALSIFICATION_SIGNING_KEY_B64: {type(exc).__name__}")
    return Ed25519Signer(raw)


def _run(args: argparse.Namespace) -> int:
    selection = args.suite.upper()
    suite_ids = ["A", "B", "C"] if selection == "ALL" else [selection]
    runs = [run_suite(sid, seed=args.seed) for sid in suite_ids]

    signer = _load_signer()
    prev_hash = GENESIS_HASH
    records: List[Dict[str, Any]] = []
    receipts: List[Dict[str, Any]] = []
    for run in runs:
        receipt = build_receipt(run, signer=signer, prev_hash=prev_hash)
        prev_hash = receipt["content_hash"]
        sealed = seal_receipt(receipt, online=args.seal_online)
        verify_ok, errors = verify_receipt(sealed)
        if not verify_ok:
            raise RuntimeError(f"receipt verification failed for suite {run['suite_id']}: {errors}")
        records.append(
            {
                "evaluation": run,
                "receipt": sealed,
                "seal": sealed.get("seal", {}),
            }
        )
        receipts.append(sealed)

    novartis_path: Optional[Path] = args.novartis_receipt
    novartis_evidence = ingest_novartis_receipt(novartis_path)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    html = render_report(records, novartis_evidence=novartis_evidence)
    out_path.write_text(html, encoding="utf-8")

    if args.receipts_out:
        receipts_path = Path(args.receipts_out)
    else:
        receipts_path = out_path.with_name(out_path.stem + ".receipts.json")
    receipts_path.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "schema": "aevion.falsification_bench.receipt_bundle.v0.1",
        "receipts": receipts,
        "novartis_evidence": novartis_evidence,
    }
    receipts_path.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    summary = summarize_runs(runs)
    summary["suite_ids"] = suite_ids
    summary["receipt_hashes"] = {
        r["body"]["suite_id"]: r["receipt_hash"] for r in receipts
    }
    summary["content_hashes"] = {
        r["body"]["suite_id"]: r["content_hash"] for r in receipts
    }
    summary["receipt_verification"] = {
        r["body"]["suite_id"]: verify_receipt(r)[0] for r in receipts
    }
    summary["novartis_receipt_status"] = novartis_evidence.get("status")
    summary["novartis_raw_data_gates"] = novartis_evidence.get("raw_data_gates")
    summary["report"] = str(out_path)
    summary["receipts_out"] = str(receipts_path)
    summary["gate_statuses"] = {
        run["suite_id"]: {g["gate"]: g["status"] for g in run["gate_results"]}
        for run in runs
    }

    if selection == "ALL":
        gate_ok = bool(summary["expected_matrix_ok"])
        gate_ok = gate_ok and all(summary["receipt_verification"].values())
    else:
        gate_ok = all(
            run["aggregate_verdict"] == run["expected_verdict"] for run in runs
        ) and all(summary["receipt_verification"].values())

    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if gate_ok else 2


def _run_spec(args: argparse.Namespace) -> int:
    try:
        spec = load_spec(args.spec)
        evidence = load_evidence(args.evidence)
        result = run_codon_spec(spec, evidence)
    except (SpecError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc), "verdict": "UNMEASURED"}, indent=2, sort_keys=True))
        return 2
    signer = _load_signer()
    receipt = build_receipt(result, signer=signer)
    sealed = seal_receipt(receipt, online=args.seal_online)
    ok, errors = verify_receipt(sealed)
    summary = {
        "conjecture_id": result["conjecture_id"],
        "overall_verdict": result["overall_verdict"],
        "dossier_verdict": sealed["body"]["dossier_verdict"],
        "canonical_verdict": sealed["body"]["verdict"],
        "gate_statuses": {g["gate"]: g["status"] for g in result["gate_results"]},
        "mandatory_checks": result["mandatory_checks"],
        "enrichment": result["enrichment"],
        "receipt_hash": sealed["receipt_hash"],
        "content_hash": sealed["content_hash"],
        "receipt_verification": ok,
        "receipt_errors": errors,
        "seal": sealed.get("seal", {}),
    }
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            render_report(
                [
                    {
                        "evaluation": result,
                        "receipt": sealed,
                        "seal": sealed.get("seal", {}),
                    }
                ]
            ),
            encoding="utf-8",
        )
        summary["report"] = str(out_path)
    if args.receipts_out or args.out:
        if args.receipts_out:
            receipts_path = Path(args.receipts_out)
        else:
            out_path = Path(args.out)
            receipts_path = out_path.with_name(out_path.stem + ".receipts.json")
        receipts_path.parent.mkdir(parents=True, exist_ok=True)
        receipts_path.write_text(
            json.dumps(
                {
                    "schema": "aevion.falsification_bench.receipt_bundle.v0.1",
                    "receipts": [sealed],
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        summary["receipts_out"] = str(receipts_path)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok and sealed["body"]["dossier_verdict"] == PASS else 2


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m falsification_bench.cli")
    sub = parser.add_subparsers(dest="cmd", required=True)
    run_parser = sub.add_parser("run", help="Run falsification suites and write dossier")
    run_parser.add_argument("--suite", choices=["all", "A", "B", "C", "a", "b", "c"], default="all")
    run_parser.add_argument("--out", default="report.html")
    run_parser.add_argument("--receipts-out", default=None)
    run_parser.add_argument("--seed", type=int, default=20261217)
    run_parser.add_argument("--seal-online", action="store_true")
    run_parser.add_argument("--novartis-receipt", type=Path, default=None)
    spec_parser = sub.add_parser(
        "run-spec", help="Run one parameterized codon-reassignment spec through all gates"
    )
    spec_parser.add_argument("--spec", type=Path, required=True)
    spec_parser.add_argument("--evidence", type=Path, required=True)
    spec_parser.add_argument("--out", default=None)
    spec_parser.add_argument("--receipts-out", default=None)
    spec_parser.add_argument("--seal-online", action="store_true")
    args = parser.parse_args(argv)
    if args.cmd == "run":
        return _run(args)
    if args.cmd == "run-spec":
        return _run_spec(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
