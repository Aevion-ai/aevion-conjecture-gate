---
name: conjecture-gate
description: Validate Claude Conjectures computational or wet-lab runs with fail-closed negative controls, Ed25519 ovrs.receipt.v0.1 signing, and 6-month null-result publication dossiers.
---
# Aevion Conjecture Gate Workflow
1. Always hash input FASTA/PDB/mmCIF structures and the `anthropics/via-align` binary before executing.
2. Require at least one negative control (catalytic mutant, shuffled sequence, or decoy structure).
3. Call `verify_conjecture_run` via the `aevion-conjecture-gate` MCP server:
   - Non-zero tool exit code -> `FAIL` (never launder to `PASS`).
   - Missing negative control -> `HOLD`.
   - Contaminated negative control -> `FAIL`.
   - Clean negative control + negative primary assay -> `PASS` (`NULL_RESULT_VERIFIED`).
4. Call `export_null_result_dossier` to produce a tamper-evident 6-month open-science report that explicitly states what was NOT checked.
