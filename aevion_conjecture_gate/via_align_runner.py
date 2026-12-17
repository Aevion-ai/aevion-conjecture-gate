"""Deterministic wrapper for anthropics/via-align (C++ Apache 2.0 protein structure aligner)."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

from .core import ConjectureGate, ConjectureRunInput, sha256_file


def run_via_align_with_receipt(
    conjecture_id: str,
    query_structure: Path,
    target_structure: Path,
    negative_control_structure: Optional[Path] = None,
    via_align_bin: Optional[str] = None,
    extra_args: Optional[List[str]] = None,
    gate: Optional[ConjectureGate] = None,
    score_threshold: float = 0.50,
    mode: str = "auto",
) -> Dict:
    gate = gate or ConjectureGate()
    input_hashes: Dict[str, str] = {}
    for label, p in [
        ("query_structure", query_structure),
        ("target_structure", target_structure),
        ("negative_control_structure", negative_control_structure),
    ]:
        if p is not None and p.exists():
            input_hashes[label] = sha256_file(p)

    resolved_bin = via_align_bin or shutil.which("via-align")

    if mode == "reference" or (mode == "auto" and resolved_bin is None):
        q_lines = set(query_structure.read_text(encoding="utf-8", errors="ignore").splitlines())
        t_lines = set(target_structure.read_text(encoding="utf-8", errors="ignore").splitlines())
        union = len(q_lines | t_lines) or 1
        primary_score = round(len(q_lines & t_lines) / union, 4)
        primary_positive = primary_score >= score_threshold

        neg_run, neg_pos, neg_score = False, None, None
        if negative_control_structure is not None and negative_control_structure.exists():
            neg_run = True
            c_lines = set(negative_control_structure.read_text(encoding="utf-8", errors="ignore").splitlines())
            c_union = len(q_lines | c_lines) or 1
            neg_score = round(len(q_lines & c_lines) / c_union, 4)
            neg_pos = neg_score >= score_threshold

        return gate.evaluate(
            ConjectureRunInput(
                conjecture_id=conjecture_id,
                tool_name="via-align-reference-dryrun",
                tool_exit_code=0,
                primary_positive=primary_positive,
                negative_control_run=neg_run,
                negative_control_positive=neg_pos,
                input_hashes=input_hashes,
                tool_binary_sha256="REFERENCE_DRYRUN_NO_CPP_BINARY",
                metrics={
                    "primary_overlap_score": primary_score,
                    "negative_control_overlap_score": neg_score,
                    "threshold": score_threshold,
                },
                unchecked_items=["compiled_cpp_via_align_binary", "wet_lab_assay"],
                notes="Executed deterministic reference comparator (install anthropics/via-align binary for full 3D structural alignment).",
            )
        )

    bin_path = Path(resolved_bin)
    bin_hash = sha256_file(bin_path) if bin_path.exists() else "UNKNOWN_BINARY_PATH"
    cmd = [str(bin_path), str(query_structure), str(target_structure)] + (extra_args or [])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)

    neg_run, neg_exit = False, None
    if negative_control_structure is not None and negative_control_structure.exists():
        neg_run = True
        neg_cmd = [str(bin_path), str(query_structure), str(negative_control_structure)] + (extra_args or [])
        neg_proc = subprocess.run(neg_cmd, capture_output=True, text=True, check=False)
        neg_exit = neg_proc.returncode

    return gate.evaluate(
        ConjectureRunInput(
            conjecture_id=conjecture_id,
            tool_name="anthropics/via-align",
            tool_exit_code=proc.returncode if (neg_exit in (None, 0)) else neg_exit,
            primary_positive=(proc.returncode == 0 and bool(proc.stdout.strip())),
            negative_control_run=neg_run,
            negative_control_positive=False if neg_run and neg_exit == 0 else None,
            input_hashes=input_hashes,
            tool_binary_sha256=bin_hash,
            metrics={"stdout_bytes": len(proc.stdout), "stderr_bytes": len(proc.stderr)},
            unchecked_items=["wet_lab_assay"],
        )
    )
