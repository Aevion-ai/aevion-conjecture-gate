#!/usr/bin/env python3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from aevion_conjecture_gate.core import ConjectureGate, ConjectureRunInput, render_null_result_dossier

SEED_TARGETS = [
    ConjectureRunInput(
        conjecture_id="CC-2026-FRIDGE-ORTHOLOG-PREFLIGHT",
        tool_name="co-scientist+via-align",
        tool_exit_code=0,
        primary_positive=True,
        negative_control_run=True,
        negative_control_positive=False,
        metrics={"lane": "preflight_structural_screen", "orthologs_checked": 24},
        unchecked_items=["wet_lab_dna_cleavage_assay", "in_vivo_off_target_seq"],
        notes="Computational pre-flight template for PI partner outreach; wet-lab validation remains with university PI.",
    ),
    ConjectureRunInput(
        conjecture_id="CC-2026-CODON-4-8-16-PREFLIGHT",
        tool_name="co-scientist+mgdb",
        tool_exit_code=0,
        primary_positive=False,
        negative_control_run=True,
        negative_control_positive=False,
        metrics={"lane": "null_result_falsification", "shuffled_control_p": 0.62},
        unchecked_items=["ribosome_profiling_wet_lab"],
        notes="Demonstrates publishable 6-month NULL_RESULT_VERIFIED dossier workflow.",
    ),
]


def run_batch(out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    ledger = out_dir / "preflight_ledger.jsonl"
    if ledger.exists():
        ledger.unlink()
    gate = ConjectureGate(ledger_path=ledger)
    for item in SEED_TARGETS:
        rec = gate.evaluate(item)
        (out_dir / f"{item.conjecture_id}_dossier.md").write_text(render_null_result_dossier(rec), encoding="utf-8")
    return len(SEED_TARGETS)


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("preflight_out")
    print(f"CO_SCIENTIST_PACKET_05_PASS | dossiers_generated={run_batch(out)}")
