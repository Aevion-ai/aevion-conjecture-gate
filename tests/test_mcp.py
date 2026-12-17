"""Smoke tests for the aevion-conjecture-gate MCP stdio server (in-process handle_request)."""
import json

from aevion_conjecture_gate.core import ConjectureGate, ConjectureRunInput
from aevion_conjecture_gate.mcp_server import MCPServer


def call(server, method, params=None, id_=1):
    req = {"jsonrpc": "2.0", "id": id_, "method": method}
    if params is not None:
        req["params"] = params
    return server.handle_request(req)


def test_initialize():
    r = call(MCPServer(), "initialize")
    assert r["result"]["serverInfo"]["name"] == "aevion-conjecture-gate"
    assert r["result"]["protocolVersion"] == "2024-11-05"


def test_tools_list_three():
    r = call(MCPServer(), "tools/list")
    names = [t["name"] for t in r["result"]["tools"]]
    assert names == ["verify_conjecture_run", "verify_receipt_chain", "export_null_result_dossier"]


def test_tools_call_verify_conjecture_run():
    r = call(MCPServer(), "tools/call", {
        "name": "verify_conjecture_run",
        "arguments": {
            "conjecture_id": "mcp1", "tool_name": "t", "tool_exit_code": 0,
            "primary_positive": True, "negative_control_run": True,
            "negative_control_positive": False,
        },
    })
    receipt = json.loads(r["result"]["content"][0]["text"])
    assert receipt["body"]["verdict"] == "PASS"


def test_tools_call_verify_receipt_chain_good():
    g = ConjectureGate()
    r1 = g.evaluate(ConjectureRunInput(conjecture_id="a", tool_name="t", tool_exit_code=0,
                                      primary_positive=True, negative_control_run=True,
                                      negative_control_positive=False))
    r2 = g.evaluate(ConjectureRunInput(conjecture_id="b", tool_name="t", tool_exit_code=0,
                                      primary_positive=False, negative_control_run=True,
                                      negative_control_positive=False))
    r = call(MCPServer(), "tools/call", {"name": "verify_receipt_chain", "arguments": {"receipts": [r1, r2]}})
    assert json.loads(r["result"]["content"][0]["text"])["verdict"] == "PASS"


def test_tools_call_export_null_result_dossier():
    g = ConjectureGate()
    rec = g.evaluate(ConjectureRunInput(conjecture_id="d1", tool_name="t", tool_exit_code=0,
                                       primary_positive=True, negative_control_run=True,
                                       negative_control_positive=False))
    r = call(MCPServer(), "tools/call", {"name": "export_null_result_dossier", "arguments": {"receipt": rec}})
    assert "d1" in r["result"]["content"][0]["text"]


def test_unknown_tool_returns_method_not_found():
    r = call(MCPServer(), "tools/call", {"name": "bogus", "arguments": {}})
    assert r["error"]["code"] == -32601
