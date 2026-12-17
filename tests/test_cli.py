"""Smoke tests for the aevion-conjecture-gate CLI entrypoint and exit codes."""
import json
import subprocess
import sys

from aevion_conjecture_gate.cli import main
from aevion_conjecture_gate.core import ConjectureGate, ConjectureRunInput


def test_cli_verify_pass_exits_0(tmp_path, capsys):
    ledger = tmp_path / "l.jsonl"
    rc = main([
        "verify", "--conjecture-id", "c1", "--tool", "t", "--exit-code", "0",
        "--primary-positive", "true", "--neg-control-run", "--neg-control-positive", "false",
        "--ledger", str(ledger),
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["body"]["verdict"] == "PASS"


def test_cli_verify_hold_exits_2(tmp_path, capsys):
    rc = main([
        "verify", "--conjecture-id", "c2", "--primary-positive", "true",
        "--ledger", str(tmp_path / "l2.jsonl"),
    ])
    assert rc == 2
    out = json.loads(capsys.readouterr().out)
    assert out["body"]["verdict"] == "HOLD"


def test_cli_check_chain_good_exits_0(tmp_path):
    ledger = tmp_path / "chain.jsonl"
    g = ConjectureGate(ledger_path=ledger)
    g.evaluate(ConjectureRunInput(conjecture_id="a", tool_name="t", tool_exit_code=0,
                                 primary_positive=True, negative_control_run=True,
                                 negative_control_positive=False))
    g.evaluate(ConjectureRunInput(conjecture_id="b", tool_name="t", tool_exit_code=0,
                                 primary_positive=False, negative_control_run=True,
                                 negative_control_positive=False))
    assert main(["check-chain", str(ledger)]) == 0


def test_cli_check_chain_tampered_exits_1(tmp_path):
    ledger = tmp_path / "chain.jsonl"
    g = ConjectureGate(ledger_path=ledger)
    g.evaluate(ConjectureRunInput(conjecture_id="a", tool_name="t", tool_exit_code=0,
                                 primary_positive=True, negative_control_run=True,
                                 negative_control_positive=False))
    lines = ledger.read_text().splitlines(keepends=True)
    obj = json.loads(lines[0])
    obj["body"]["metrics"]["injected"] = True
    ledger.write_text(json.dumps(obj, sort_keys=True) + "\n")
    assert main(["check-chain", str(ledger)]) == 1


def test_cli_dossier_prints_markdown(tmp_path, capsys):
    ledger = tmp_path / "l.jsonl"
    g = ConjectureGate(ledger_path=ledger)
    g.evaluate(ConjectureRunInput(conjecture_id="d1", tool_name="t", tool_exit_code=0,
                                 primary_positive=True, negative_control_run=True,
                                 negative_control_positive=False))
    rc = main(["dossier", str(ledger)])
    assert rc == 0
    assert "d1" in capsys.readouterr().out


def test_cli_module_runs_as_script(tmp_path):
    ledger = tmp_path / "l.jsonl"
    p = subprocess.run(
        [sys.executable, "-m", "aevion_conjecture_gate.cli", "verify",
         "--conjecture-id", "s1", "--primary-positive", "true",
         "--neg-control-run", "--neg-control-positive", "false", "--ledger", str(ledger)],
        capture_output=True, text=True,
    )
    assert p.returncode == 0, p.stderr
