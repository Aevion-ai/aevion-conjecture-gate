"""Zero-dependency Model Context Protocol (MCP) stdio server for Aevion Conjecture Gate."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

from .core import (
    ConjectureGate,
    ConjectureRunInput,
    ReceiptSigner,
    render_null_result_dossier,
    verify_chain,
)

SERVER_INFO = {"name": "aevion-conjecture-gate", "version": "0.1.0"}
PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "verify_conjecture_run",
        "description": "Evaluate a biological conjecture run (via-align, mgdb, or wet-lab) fail-closed and emit a signed ovrs.receipt.v0.1 record.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "conjecture_id": {"type": "string"},
                "tool_name": {"type": "string"},
                "tool_exit_code": {"type": "integer"},
                "primary_positive": {"type": ["boolean", "null"]},
                "negative_control_run": {"type": "boolean"},
                "negative_control_positive": {"type": ["boolean", "null"]},
                "claimed_verdict": {"type": ["string", "null"]},
                "metrics": {"type": "object"},
                "unchecked_items": {"type": "array", "items": {"type": "string"}},
                "notes": {"type": "string"},
            },
            "required": ["conjecture_id", "tool_name", "tool_exit_code", "primary_positive", "negative_control_run"],
        },
    },
    {
        "name": "verify_receipt_chain",
        "description": "Independently verify cryptographic signatures and SHA-256 chain links for a list of ovrs.receipt.v0.1 records.",
        "inputSchema": {
            "type": "object",
            "properties": {"receipts": {"type": "array", "items": {"type": "object"}}},
            "required": ["receipts"],
        },
    },
    {
        "name": "export_null_result_dossier",
        "description": "Render a 6-month open-science / null-result publication dossier in Markdown from a signed receipt.",
        "inputSchema": {
            "type": "object",
            "properties": {"receipt": {"type": "object"}},
            "required": ["receipt"],
        },
    },
]


class MCPServer:
    def __init__(self, ledger_path: Path | None = None):
        self.signer = ReceiptSigner()
        self.gate = ConjectureGate(signer=self.signer, ledger_path=ledger_path)

    def handle_request(self, req: Dict[str, Any]) -> Dict[str, Any] | None:
        method = req.get("method")
        req_id = req.get("id")
        params = req.get("params") or {}
        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO},
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            try:
                if name == "verify_conjecture_run":
                    receipt = self.gate.evaluate(
                        ConjectureRunInput(
                            conjecture_id=args["conjecture_id"],
                            tool_name=args["tool_name"],
                            tool_exit_code=int(args["tool_exit_code"]),
                            primary_positive=args.get("primary_positive"),
                            negative_control_run=bool(args["negative_control_run"]),
                            negative_control_positive=args.get("negative_control_positive"),
                            claimed_verdict=args.get("claimed_verdict"),
                            metrics=args.get("metrics") or {},
                            unchecked_items=args.get("unchecked_items") or [],
                            notes=args.get("notes") or "",
                        )
                    )
                    text = json.dumps(receipt, sort_keys=True)
                elif name == "verify_receipt_chain":
                    verdict, errors = verify_chain(args["receipts"])
                    text = json.dumps({"verdict": verdict, "errors": errors}, sort_keys=True)
                elif name == "export_null_result_dossier":
                    text = render_null_result_dossier(args["receipt"])
                else:
                    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": text}]}}
            except Exception as exc:
                return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"ERROR: {exc}"}]}}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

    def run_stdio(self) -> None:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
                sys.stdout.flush()
                continue
            resp = self.handle_request(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()


if __name__ == "__main__":
    MCPServer().run_stdio()
