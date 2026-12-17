"""Smoke test for the two-ontology context graph export."""
import json

from aevion_conjecture_gate.ontology import AEVION_ONTOLOGY, export_ontology


def test_ontology_export_roundtrip(tmp_path):
    p = export_ontology(tmp_path / "ontology.json")
    data = json.loads(p.read_text(encoding="utf-8"))
    assert data["schema"] == "aevion.context_graph.v0.1"
    assert data["organization"]["uei"] == "JFCXAGHB3QM6"
    assert any(prod["name"] == "aevion-conjecture-gate"
               for prod in data["business_ontology"]["products"])
    assert AEVION_ONTOLOGY["schema"] == data["schema"]
