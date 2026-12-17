"""CLI entrypoint for aevion-conjecture-gate."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .core import ConjectureGate, ConjectureRunInput, render_null_result_dossier, verify_chain
from .mcp_server import MCPServer


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="aevion-conjecture-gate")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Emit a signed ovrs.receipt.v0.1 record")
    p_ver.add_argument("--conjecture-id", required=True)
    p_ver.add_argument("--tool", default="anthropics/via-align")
    p_ver.add_argument("--exit-code", type=int, default=0)
    p_ver.add_argument("--primary-positive", choices=["true", "false", "null"], required=True)
    p_ver.add_argument("--neg-control-run", action="store_true")
    p_ver.add_argument("--neg-control-positive", choices=["true", "false", "null"], default="null")
    p_ver.add_argument("--ledger", type=Path, default=None)

    p_chk = sub.add_parser("check-chain", help="Verify a JSONL receipt ledger")
    p_chk.add_argument("ledger", type=Path)

    p_dos = sub.add_parser("dossier", help="Render 6-month null-result Markdown dossier from last receipt")
    p_dos.add_argument("ledger", type=Path)

    sub.add_parser("mcp", help="Run stdio MCP server")

    args = parser.parse_args(argv)
    parse_tri = lambda v: True if v == "true" else (False if v == "false" else None)

    if args.cmd == "verify":
        gate = ConjectureGate(ledger_path=args.ledger)
        rec = gate.evaluate(
            ConjectureRunInput(
                conjecture_id=args.conjecture_id,
                tool_name=args.tool,
                tool_exit_code=args.exit_code,
                primary_positive=parse_tri(args.primary_positive),
                negative_control_run=args.neg_control_run,
                negative_control_positive=parse_tri(args.neg_control_positive),
            )
        )
        print(json.dumps(rec, indent=2, sort_keys=True))
        return 0 if rec["body"]["verdict"] == "PASS" else 2

    if args.cmd == "check-chain":
        receipts = [json.loads(ln) for ln in args.ledger.read_text(encoding="utf-8").splitlines() if ln.strip()]
        verdict, errors = verify_chain(receipts)
        print(json.dumps({"verdict": verdict, "count": len(receipts), "errors": errors}, indent=2))
        return 0 if verdict == "PASS" else 1

    if args.cmd == "dossier":
        receipts = [json.loads(ln) for ln in args.ledger.read_text(encoding="utf-8").splitlines() if ln.strip()]
        print(render_null_result_dossier(receipts[-1]))
        return 0

    if args.cmd == "mcp":
        MCPServer().run_stdio()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
