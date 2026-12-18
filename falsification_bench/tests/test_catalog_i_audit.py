import base64
import hashlib
import json
from pathlib import Path

import pytest

from falsification_bench import catalog_i_audit as audit
from falsification_bench.dossier import Ed25519Signer, build_receipt, verify_receipt
from falsification_bench.gates import FALSIFIED, PASS, UNMEASURED, canonical_json, sha256_obj


PEPTIDE = "MQSLISPVTKAILVALFIFAILLILYVILWYICRDVDCDHGI"


def j(obj):
    return 200, "application/json", json.dumps(obj).encode("utf-8")


def text(value, ctype="text/plain"):
    return 200, ctype, value.encode("utf-8")


class FakeTransport:
    def __init__(self, mapping):
        self.mapping = dict(mapping)
        self.calls = []

    def __call__(self, url, method, body, headers, timeout):
        self.calls.append((method, url, body))
        if url not in self.mapping:
            return 404, "application/json", b'{"error":"not found"}', "HTTP_404"
        value = self.mapping[url]
        if callable(value):
            value = value(body)
        if isinstance(value, Exception):
            raise value
        if len(value) == 3:
            return value[0], value[1], value[2], None
        return value


def fixed_clock():
    return "2026-12-18T12:00:00Z"


# ---------------------------------------------------------------------------
# Cache tests
# ---------------------------------------------------------------------------

def test_cache_stores_body_and_required_metadata_and_reuses(tmp_path):
    url = "https://example.invalid/api?x=1"
    payload = b'{"hello":"world"}'
    transport = FakeTransport({url: (200, "application/json", payload)})
    client = audit.CachedHttpClient(cache_dir=tmp_path, transport=transport, clock=fixed_clock)

    first = client.request(url)
    assert first.status == 200
    assert first.from_cache is False
    assert first.sha256 == hashlib.sha256(payload).hexdigest()
    assert first.fetched_at_utc == "2026-12-18T12:00:00Z"
    meta = json.loads(Path(first.meta_path).read_text(encoding="utf-8"))
    assert meta["url"] == url
    assert meta["http_status"] == 200
    assert meta["fetched_at_utc"] == "2026-12-18T12:00:00Z"
    assert meta["sha256"] == hashlib.sha256(payload).hexdigest()
    assert Path(first.body_path).read_bytes() == payload
    assert meta["body_file"] == Path(first.body_path).name
    assert len(transport.calls) == 1

    second = client.request(url)
    assert second.from_cache is True
    assert second.body == payload
    assert second.sha256 == first.sha256
    assert second.fetched_at_utc == first.fetched_at_utc
    assert len(transport.calls) == 1


def test_cache_stores_failures_and_offline_cache_miss_fails_closed(tmp_path):
    url = "https://example.invalid/rate-limited"
    payload = b'{"error":"rate limited"}'
    transport = FakeTransport({url: (429, "application/json", payload)})
    client = audit.CachedHttpClient(cache_dir=tmp_path, transport=transport, clock=fixed_clock)
    first = client.request(url)
    assert first.status == 429
    assert first.ok is False
    assert first.error == "HTTP_429"
    meta_paths = list(tmp_path.glob("*.json"))
    assert len(meta_paths) == 1
    meta = json.loads(meta_paths[0].read_text(encoding="utf-8"))
    assert meta["http_status"] == 429
    assert meta["error"] == "HTTP_429"
    assert meta["sha256"] == hashlib.sha256(payload).hexdigest()
    assert meta["url"] == url

    class FailIfCalled:
        def __call__(self, *args, **kwargs):
            raise AssertionError("network must not be called")

    cached_client = audit.CachedHttpClient(cache_dir=tmp_path, transport=FailIfCalled(), clock=fixed_clock)
    cached = cached_client.request(url)
    assert cached.from_cache is True
    assert cached.status == 429
    assert cached.error == "HTTP_429"

    offline = audit.CachedHttpClient(cache_dir=tmp_path, transport=FailIfCalled(), offline=True, clock=fixed_clock)
    miss = offline.request("https://example.invalid/never-cached")
    assert miss.ok is False
    assert miss.status == 0
    assert miss.error == "CACHE_MISS_OFFLINE"


def test_post_body_is_part_of_cache_key_and_metadata(tmp_path):
    url = "https://example.invalid/graphql"
    payload = {"query": "query { x }"}
    transport = FakeTransport({
        url: lambda body: j({"echo": json.loads(body.decode("utf-8"))["query"]})
    })
    client = audit.CachedHttpClient(cache_dir=tmp_path, transport=transport, clock=fixed_clock)
    r1 = client.post_json(url, payload)
    r2 = client.post_json(url, {"query": "query { y }"})
    assert r1.cache_key != r2.cache_key
    assert len(list(tmp_path.glob("*.json"))) == 2
    meta = json.loads(Path(r1.meta_path).read_text(encoding="utf-8"))
    assert meta["method"] == "POST"
    assert meta["request_body_sha256"] == hashlib.sha256(canonical_json(payload)).hexdigest()
    assert json.loads(meta["request_body_text"]) == payload


# ---------------------------------------------------------------------------
# Synthetic API fixtures
# ---------------------------------------------------------------------------

def srl_mapping():
    gnomad = {
        "data": {
            "variant": {
                "variant_id": "16-4206754-TC-T",
                "reference_genome": "GRCh38",
                "chrom": "16",
                "pos": 4206754,
                "ref": "TC",
                "alt": "T",
                "genome": {
                    "ac": 1000, "an": 4000, "af": 0.25, "homozygote_count": 300,
                    "populations": [
                        {"id": "afr", "ac": 500, "an": 2000, "homozygote_count": 150},
                        {"id": "nfe", "ac": 500, "an": 2000, "homozygote_count": 150},
                        {"id": "afr_sub", "ac": 1, "an": 2, "homozygote_count": 0},
                        {"id": "remaining", "ac": 10, "an": 20, "homozygote_count": 1},
                    ],
                },
                "exome": {
                    "ac": 1200, "an": 4000, "af": 0.30, "homozygote_count": 700,
                    "populations": [
                        {"id": "afr", "ac": 400, "an": 2000, "homozygote_count": 250},
                        {"id": "nfe", "ac": 500, "an": 2000, "homozygote_count": 300},
                        {"id": "eas", "ac": 300, "an": 2000, "homozygote_count": 150},
                    ],
                },
            }
        }
    }
    n = 120
    genotypes = [i % 3 for i in range(n)]
    data = [float(i % 5) + (0.01 if i % 2 else -0.01) for i in range(n)]
    dyneq = {
        "data": data, "genotypes": genotypes, "nes": -0.0131, "pValue": 0.5549,
        "hetCount": 40, "homoAltCount": 40, "homoRefCount": 40, "error": 0.022,
    }
    sqtl_m = {"data": [{
        "pValue": 9.26425e-186, "nes": 1.26858,
        "phenotype": "chr16:4204634:4206727:clu_15033:ENSG00000185739.13",
        "geneSymbol": "SRL", "tissueSiteDetailId": "Muscle_Skeletal",
        "variantId": "chr16_4206754_TC_T_b38",
    }]}
    sqtl_h = {"data": [{
        "pValue": 4.79939e-34, "nes": 0.636245,
        "phenotype": "chr16:4204634:4206727:clu_13456:ENSG00000185739.13",
        "geneSymbol": "SRL", "tissueSiteDetailId": "Heart_Left_Ventricle",
        "variantId": "chr16_4206754_TC_T_b38",
    }]}
    return {
        audit.GNOMAD_URL: j(gnomad),
        f"{audit.GTEX_BASE}/reference/gene?geneId=SRL&datasetId=gtex_v8": j({"data": [{
            "gencodeId": "ENSG00000185739.13", "geneSymbol": "SRL",
            "chromosome": "16", "start": 4200000, "end": 4210000, "strand": 1,
        }]}),
        f"{audit.GTEX_BASE}/dataset/variant?snpId=rs58255304&datasetId=gtex_v8": j({"data": [{
            "variantId": "chr16_4206754_TC_T_b38", "snpId": "rs58255304",
            "pos": 4206754, "ref": "TC", "alt": "T",
        }]}),
        f"{audit.GTEX_BASE}/expression/medianGeneExpression?gencodeId=ENSG00000185739.13"
        "&tissueSiteDetailId=Muscle_Skeletal&datasetId=gtex_v8": j({"data": [{
            "median": 235.505, "tissueSiteDetailId": "Muscle_Skeletal", "datasetId": "gtex_v8",
        }]}),
        f"{audit.GTEX_BASE}/association/dyneqtl?gencodeId=ENSG00000185739.13"
        "&variantId=chr16_4206754_TC_T_b38&tissueSiteDetailId=Muscle_Skeletal&datasetId=gtex_v8": j(dyneq),
        f"{audit.GTEX_BASE}/association/singleTissueSqtl?gencodeId=ENSG00000185739.13"
        "&variantId=chr16_4206754_TC_T_b38&tissueSiteDetailId=Muscle_Skeletal&datasetId=gtex_v8": j(sqtl_m),
        f"{audit.GTEX_BASE}/association/singleTissueSqtl?gencodeId=ENSG00000185739.13"
        "&variantId=chr16_4206754_TC_T_b38&tissueSiteDetailId=Heart_Left_Ventricle&datasetId=gtex_v8": j(sqtl_h),
    }


def _codons_for_aa(aa):
    return sorted([c for c, a in audit.CODON_TABLE.items() if a == aa])


def _encode_peptide(peptide, salt=0):
    codons = []
    for i, aa in enumerate(peptide):
        choices = _codons_for_aa(aa)
        codons.append(choices[(i + salt) % len(choices)])
    return codons


def _seq_from_codons(codons, reverse=False):
    seq = "CCCCCC" + "".join(codons) + "TAA" + "GGGGGG"
    return audit.reverse_complement(seq) if reverse else seq


def linc_mapping():
    human_codons = _encode_peptide(PEPTIDE, salt=0)
    human_seq = _seq_from_codons(human_codons)
    mapping = {
        f"{audit.UCSC}/getData/sequence?genome=hg38;chrom=chrX;start=2584025;end=2584154": j({"dna": human_seq}),
        f"{audit.ENSEMBL}/lookup/id/ENSG00000289007?expand=1;content-type=application/json": j({
            "id": "ENSG00000289007", "display_name": "LINC03112", "seq_region_name": "X",
            "start": 2566022, "end": 2609292, "strand": -1, "biotype": "lncRNA",
            "canonical_transcript": "ENST00000686824.2",
        }),
        f"{audit.ENSEMBL}/sequence/id/ENST00000686824?content-type=application/json;type=cdna": j({
            "id": "ENST00000686824", "seq": "ACGT" * 100,
        }),
        audit._ncbi_gene_url("LINC03112", "Homo sapiens"): j({"reports": [{
            "gene": {
                "gene_id": "101928092", "symbol": "LINC03112", "tax_id": "9606",
                "taxname": "Homo sapiens", "type": "ncRNA", "orientation": "minus",
                "chromosomes": ["X", "Y"], "transcript_count": 4, "protein_count": 0,
                "annotations": [{
                    "assembly_accession": "GCF_000001405.40", "assembly_name": "GRCh38.p14",
                    "annotation_name": "test", "genomic_locations": [{
                        "genomic_accession_version": "NC_000023.11",
                        "sequence_name": "X",
                        "genomic_range": {"begin": "2566029", "end": "2609167", "orientation": "minus"},
                    }],
                }],
            }
        }]}),
    }
    species_data = [
        ("danio_rerio", "ENSDARG00000079280", "1", 33383644, 33487375, 1, 33323644, 33497375),
        ("gallus_gallus", "ENSGALG00010002360", "1", 128784991, 128953305, 1, 128724991, 128963305),
        ("ornithorhynchus_anatinus", "ENSOANG00000041947", "15", 25197910, 25270703, 1, 25137910, 25280703),
        ("anolis_carolinensis", "ENSACAG00000005917", "3", 113536371, 113723751, -1, 113526371, 113783751),
    ]
    for idx, (sp, gid, chrom, start, end, strand, rlo, rhi) in enumerate(species_data):
        mapping[f"{audit.ENSEMBL}/lookup/symbol/{sp}/dhrsx?content-type=application/json"] = j({
            "id": gid, "seq_region_name": chrom, "start": start, "end": end, "strand": strand,
        })
        ortho_codons = _encode_peptide(PEPTIDE, salt=idx + 1)
        ortho_seq = _seq_from_codons(ortho_codons, reverse=(strand == -1))
        mapping[f"{audit.ENSEMBL}/sequence/region/{sp}/{chrom}:{rlo}..{rhi}:1?content-type=application/json"] = j({
            "seq": ortho_seq,
        })
    return mapping


def _gene_report(gene_id, symbol, taxname, chroms, gtype="PROTEIN_CODING", accession="GCF_000001405.40",
                 annotation_name="test-annotation", seq_name=None, begin=None, end=None, orientation="plus"):
    loc = {}
    if seq_name is not None:
        loc = {
            "genomic_accession_version": "NC_TEST",
            "sequence_name": seq_name,
            "genomic_range": {"begin": str(begin), "end": str(end), "orientation": orientation},
        }
    return {"reports": [{"gene": {
        "gene_id": str(gene_id), "symbol": symbol, "description": symbol,
        "tax_id": "0", "taxname": taxname, "type": gtype, "orientation": orientation,
        "chromosomes": list(chroms), "transcript_count": 1, "protein_count": 1,
        "transcript_type_counts": [{"type": "PROTEIN_CODING_MODEL", "count": 1}],
        "annotations": [{
            "assembly_accession": accession, "assembly_name": "test-assembly",
            "annotation_name": annotation_name, "annotation_release_date": "2025-01-01",
            "genomic_locations": [loc] if loc else [],
        }],
    }}]}


def _genome_report(accession, name, contig_n50, busco=None, annotation_status=None):
    info = {
        "assembly_level": "Chromosome", "assembly_name": name, "assembly_status": "current",
    }
    stats = {"contig_n50": contig_n50, "scaffold_n50": contig_n50 * 2, "number_of_contigs": 100}
    ann = {}
    if annotation_status:
        ann = {
            "status": annotation_status, "name": f"{accession}-RS_2025_01",
            "provider": "NCBI RefSeq", "release_date": "2025-01-01",
            "busco": {"complete": busco, "busco_lineage": "test_odb10"},
            "stats": {"gene_counts": {"protein_coding": 20586, "total": 33018}},
        }
    return {"reports": [{
        "accession": accession, "organism": {"organism_name": name, "tax_id": 1},
        "assembly_info": info, "assembly_stats": stats, "annotation_info": ann,
    }]}


GENE_TABLE = """PDCD1 programmed cell death 1[Manis javanica]
Gene ID: 118970805, updated on 5-Sep-2025

Reference MJ_LKY Primary Assembly NC_133167.1  from: 151271 to: 154382
mRNA  XM_037009765.1, 5 exons,  total annotated spliced exon length: 820
protein  XP_036865660.1, 5 coding  exons,  annotated AA length: 272

Exon table for  mRNA  XM_037009765.1 and protein XP_036865660.1
"""


def pdcd1_mapping():
    return {
        audit._ncbi_gene_url("PDCD1", "Homo sapiens"): j(_gene_report(5133, "PDCD1", "Homo sapiens", ["2"])),
        audit._ncbi_gene_url("PDCD1", "Manis javanica"): j(_gene_report(
            118970805, "PDCD1", "Manis javanica", ["12"], accession="GCF_040802235.1",
            annotation_name="GCF_040802235.1-RS_2025_04", seq_name="12", begin=151271,
            end=154382, orientation="plus",
        )),
        audit._ncbi_gene_url("NEU4", "Manis javanica"): j(_gene_report(
            108388596, "NEU4", "Manis javanica", ["12"], accession="GCF_040802235.1",
            annotation_name="GCF_040802235.1-RS_2025_04", seq_name="12", begin=158918,
            end=163551, orientation="plus",
        )),
        audit._ncbi_gene_url("RTP5", "Manis javanica"): j(_gene_report(
            108388598, "RTP5", "Manis javanica", ["12"], accession="GCF_040802235.1",
            annotation_name="GCF_040802235.1-RS_2025_04", seq_name="12", begin=137991,
            end=141651, orientation="plus",
        )),
        audit._ncbi_gene_url("PDCD1", "Jaculus jaculus"): j({}),
        audit._ncbi_gene_url("Neu4", "Jaculus jaculus"): j(_gene_report(
            101614914, "Neu4", "Jaculus jaculus", ["4"], accession="GCF_020740685.1",
            annotation_name="GCF_020740685.1-RS_2024_01", seq_name="4", begin=93630,
            end=98476, orientation="plus",
        )),
        audit._ncbi_genome_accession_url("GCF_040802235.1"): j(_genome_report(
            "GCF_040802235.1", "Manis javanica", 61244301, busco=0.97515124,
            annotation_status="Full annotation",
        )),
        audit._ncbi_genome_accession_url("GCF_020740685.1"): j(_genome_report(
            "GCF_020740685.1", "Jaculus jaculus", 22104564, busco=0.9794173,
            annotation_status="Full annotation",
        )),
        f"{audit.NCBI_EUTILS}/efetch.fcgi?db=gene&id=118970805&retmode=text&rettype=gene_table": text(GENE_TABLE),
    }


def brca1_mapping():
    return {
        audit._ncbi_gene_url("BRCA1", "Homo sapiens"): j(_gene_report(
            672, "BRCA1", "Homo sapiens", ["17"], accession="GCF_000001405.40"
        )),
        audit._ncbi_gene_url("BRCA1", "Spea bombifrons"): j({}),
        audit._ncbi_gene_url("BRCA2", "Spea bombifrons"): j(_gene_report(
            128474099, "BRCA2", "Spea bombifrons", ["2"], accession="GCF_027358695.1",
            annotation_name="GCF_027358695.1-RS_2023_03", seq_name="2", begin=100,
            end=2000,
        )),
        audit._ncbi_gene_url("TP53", "Spea bombifrons"): j(_gene_report(
            128491950, "TP53", "Spea bombifrons", ["4"], accession="GCF_027358695.1",
            annotation_name="GCF_027358695.1-RS_2023_03", seq_name="4", begin=300,
            end=2300,
        )),
        audit._ncbi_gene_url("IFI35", "Spea bombifrons"): j(_gene_report(
            128471670, "IFI35", "Spea bombifrons", ["13"], accession="GCF_027358695.1",
            annotation_name="GCF_027358695.1-RS_2023_03", seq_name="13", begin=6665446,
            end=6765648, orientation="minus",
        )),
        audit._ncbi_gene_url("RPL27", "Spea bombifrons"): j(_gene_report(
            128471941, "RPL27", "Spea bombifrons", ["13"], accession="GCF_027358695.1",
            annotation_name="GCF_027358695.1-RS_2023_03", seq_name="13", begin=7003986,
            end=7014319,
        )),
        audit._ncbi_genome_accession_url("GCF_027358695.1"): j(_genome_report(
            "GCF_027358695.1", "Spea bombifrons", 21170366, busco=0.9625235,
            annotation_status="Updated annotation",
        )),
        audit._ncbi_genome_taxon_url("Leptobrachium boringii"): j(_genome_report(
            "GCA_054131545.1", "Leptobrachium boringii", 6397514, annotation_status=None,
        )),
        audit._ncbi_gene_url("BRCA1", "Leptobrachium boringii"): j({}),
        audit._ncbi_gene_url("BRCA2", "Leptobrachium boringii"): j({}),
        audit._ncbi_gene_url("TP53", "Leptobrachium boringii"): j({}),
    }


def all_mapping():
    mapping = {}
    mapping.update(srl_mapping())
    mapping.update(linc_mapping())
    mapping.update(pdcd1_mapping())
    mapping.update(brca1_mapping())
    return mapping


# ---------------------------------------------------------------------------
# Helper / gate tests
# ---------------------------------------------------------------------------

def test_dnds_and_exact_orf_helpers():
    codons = _encode_peptide(PEPTIDE, salt=0)
    synonymous = _encode_peptide(PEPTIDE, salt=1)
    stats = audit.dnds_from_codons(codons, synonymous)
    assert stats["nonsyn_diff"] == 0
    assert stats["syn_diff"] > 0
    assert stats["dN"] == 0
    assert stats["dN_dS"] == 0
    # one nonsynonymous codon substitution
    mutated = list(codons)
    mutated[0] = "TGG"  # M -> W
    bad = audit.dnds_from_codons(codons, mutated)
    assert bad["nonsyn_diff"] == 1
    assert bad["dN"] > 0
    seq = _seq_from_codons(codons)
    orf = audit.find_exact_orf(seq, PEPTIDE)
    assert orf is not None
    assert orf["peptide"] == PEPTIDE
    assert len(orf["codons"]) == 42
    assert orf["stop_codon"] == "TAA"


def test_permutation_null_is_deterministic_and_low_for_unassociated_vectors():
    g = [0, 1, 2] * 60
    data = [float((i * 7) % 11) for i in range(180)]
    a = audit.permutation_null_abs_corr(data, g, n_perm=100, seed=2026)
    b = audit.permutation_null_abs_corr(data, g, n_perm=100, seed=2026)
    assert a == b
    assert a["null_score"] <= a["threshold"]


def test_strict_monotonicity_four_pass_plus_one_falsified_never_pass():
    signer = Ed25519Signer(b"\x01" * 32)
    gates = [
        {"gate": "G1", "name": "g1", "status": PASS, "metric": "m", "observed": 1.0, "threshold": 1.0,
         "counterexample": {}, "details": {}},
        {"gate": "G2", "name": "g2", "status": PASS, "metric": "m", "observed": 1.0, "threshold": 1.0,
         "counterexample": {}, "details": {}},
        {"gate": "G3", "name": "g3", "status": PASS, "metric": "m", "observed": 1.0, "threshold": 1.0,
         "counterexample": {}, "details": {}},
        {"gate": "G4", "name": "g4", "status": PASS, "metric": "m", "observed": 1.0, "threshold": 1.0,
         "counterexample": {}, "details": {}},
        {"gate": "G5", "name": "g5", "status": FALSIFIED, "metric": "m", "observed": 0.0, "threshold": 1.0,
         "counterexample": {"reason": "4-of-5 counterexample"}, "details": {}},
    ]
    evaluation = {
        "suite_id": "CAT1-TEST", "conjecture_id": "CAT1-TEST", "title": "monotonicity",
        "claim": "4 PASS + 1 FALSIFIED cannot PASS", "expected_verdict": None,
        "dataset_sha256": sha256_obj({"x": 1}), "conjecture_sha256": sha256_obj({"y": 2}),
        "gate_results": gates,
    }
    receipt = build_receipt(evaluation, signer=signer, timestamp="2026-12-18T00:00:00Z")
    assert receipt["body"]["dossier_verdict"] == FALSIFIED
    assert receipt["body"]["verdict"] == "FAIL"
    assert receipt["body"]["readiness"] is False
    assert "badge_url" not in receipt
    valid, errors = verify_receipt(receipt)
    assert valid, errors

    holds = [dict(g) for g in gates]
    holds[4] = dict(holds[4], status=UNMEASURED, counterexample={"reason": "missing raw reads"})
    evaluation["gate_results"] = holds
    hold_receipt = build_receipt(evaluation, signer=signer, timestamp="2026-12-18T00:00:00Z")
    assert hold_receipt["body"]["dossier_verdict"] == "HOLD"
    assert hold_receipt["body"]["readiness"] is False
    valid, errors = verify_receipt(hold_receipt)
    assert valid, errors


# ---------------------------------------------------------------------------
# Evaluator tests (no live network)
# ---------------------------------------------------------------------------

def test_srl_evaluator_grounding_null_subgroups_and_fail_closed_g3(tmp_path):
    client = audit.CachedHttpClient(
        cache_dir=tmp_path, transport=FakeTransport(srl_mapping()), clock=fixed_clock
    )
    evaluation, responses = audit.evaluate_srl(client)
    assert len(responses) == 7
    gates = {g["gate"]: g for g in evaluation["gate_results"]}
    assert gates["G1"]["status"] == PASS
    assert gates["G2"]["status"] == PASS
    assert gates["G3"]["status"] == UNMEASURED
    assert gates["G4"]["status"] == PASS
    assert gates["G5"]["status"] == PASS
    assert evaluation["aggregate_verdict"] == "HOLD"
    summary = evaluation["evidence_summary"]["summary"]
    assert summary["variant_id"] == "16-4206754-TC-T"
    assert summary["combined_alt_homozygote_fraction_weighted"] == pytest.approx(0.25)
    assert summary["genome"]["homozygote_count"] == 300
    assert summary["exome"]["homozygote_count"] == 700
    null_stats = gates["G2"]["details"]["null_control"]
    assert null_stats["n_perm"] == 200
    assert null_stats["seed"] == 2026
    assert gates["G4"]["details"]["min_alt_af"] == pytest.approx(0.15)
    assert gates["G4"]["details"]["eligible_groups"]
    assert all("_sub" not in g["id"] and g["id"] != "remaining"
               for g in gates["G4"]["details"]["eligible_groups"])
    # G3 is fail-closed and must not invent a numeric observed effect.
    assert gates["G3"]["observed"] is None
    assert "NO_DIRECTIONAL_ISOFORM_RAW_READ_EVIDENCE" in gates["G3"]["counterexample"]["reason"]


def test_srl_rate_limit_is_cached_and_unmeasured(tmp_path):
    mapping = srl_mapping()
    mapping[audit.GNOMAD_URL] = (429, "application/json", b'{"error":"rate limit"}')
    client = audit.CachedHttpClient(
        cache_dir=tmp_path, transport=FakeTransport(mapping), clock=fixed_clock
    )
    evaluation, responses = audit.evaluate_srl(client)
    gates = {g["gate"]: g for g in evaluation["gate_results"]}
    assert gates["G1"]["status"] == UNMEASURED
    assert gates["G1"]["observed"] is None
    assert gates["G1"]["counterexample"]["status"] == "SOURCE_UNAVAILABLE"
    assert evaluation["aggregate_verdict"] == "HOLD"
    gnomad_resp = next(r for r in responses if r.url == audit.GNOMAD_URL)
    assert gnomad_resp.status == 429
    meta = json.loads(Path(gnomad_resp.meta_path).read_text(encoding="utf-8"))
    assert meta["http_status"] == 429
    assert meta["url"] == audit.GNOMAD_URL
    assert meta["sha256"] == hashlib.sha256(b'{"error":"rate limit"}').hexdigest()
    assert meta["fetched_at_utc"] == "2026-12-18T12:00:00Z"


def test_linc03112_evaluator_passes_codon_null_and_replays(tmp_path):
    client = audit.CachedHttpClient(
        cache_dir=tmp_path, transport=FakeTransport(linc_mapping()), clock=fixed_clock
    )
    evaluation, responses = audit.evaluate_linc03112(client)
    gates = {g["gate"]: g for g in evaluation["gate_results"]}
    assert all(gates[g]["status"] == PASS for g in ("G1", "G2", "G3", "G4", "G5"))
    assert evaluation["aggregate_verdict"] == PASS
    assert len(evaluation["evidence_summary"]["summary"]["orthologs"]) == 4
    perm = evaluation["evidence_summary"]["codon_permutation"]
    assert perm["observed_mean_identity"] == pytest.approx(1.0)
    assert perm["p_value"] <= 0.01
    assert perm["max_dnds"] == pytest.approx(0.0)
    assert perm["n_perm"] == 200
    assert gates["G2"]["observed"] == pytest.approx(perm["p_value"])
    assert gates["G3"]["observed"] == pytest.approx(1.0)
    assert gates["G3"]["metric"] == "min_cross_lineage_codon_identity"
    assert gates["G3"]["details"]["scope"] == "FOUR_TAXON_CODON_IDENTITY_ONLY"
    assert "NOT proteomics or translation evidence" in gates["G3"]["details"]["interpretation"]
    assert evaluation["verdict_scope"] == "SEQUENCE_SUBSET_4_TAXA_NO_TRANSLATION_EVIDENCE"
    assert gates["G4"]["observed"] == pytest.approx(0.0)
    assert gates["G5"]["details"]["replay_digest_sha256"]


def test_pdcd1_evaluator_records_pangolin_annotation_and_holds_for_raw_evidence(tmp_path):
    client = audit.CachedHttpClient(
        cache_dir=tmp_path, transport=FakeTransport(pdcd1_mapping()), clock=fixed_clock
    )
    evaluation, responses = audit.evaluate_pdcd1(client)
    gates = {g["gate"]: g for g in evaluation["gate_results"]}
    assert gates["G1"]["status"] == PASS
    assert gates["G2"]["status"] == PASS
    assert gates["G3"]["status"] == UNMEASURED
    assert gates["G4"]["status"] == UNMEASURED
    assert gates["G5"]["status"] == PASS
    assert evaluation["aggregate_verdict"] == "HOLD"
    summary = evaluation["evidence_summary"]["summary"]
    assert summary["manis_pdcd1"]["type"] == "PROTEIN_CODING"
    assert summary["manis_pdcd1"]["transcript_count"] == 1
    assert summary["manis_chr12_order"] == [
        {"begin": 137991, "end": 141651, "symbol": "RTP5"},
        {"begin": 151271, "end": 154382, "symbol": "PDCD1"},
        {"begin": 158918, "end": 163551, "symbol": "NEU4"},
    ]
    assert summary["jaculus_pdcd1"] is None
    assert summary["jaculus_neu4"]["gene_id"] == "101614914"
    assert any("annotated AA length: 272" in line for line in summary["manis_gene_table_lines"])
    assert "RAW_READ_AND_TRANSCRIPT_EVIDENCE_UNAVAILABLE" in gates["G3"]["counterexample"]["reason"]
    assert gates["G3"]["observed"] is None
    assert gates["G4"]["observed"] is None


def test_brca1_evaluator_marks_unannotated_mustache_toad_unmeasured(tmp_path):
    client = audit.CachedHttpClient(
        cache_dir=tmp_path, transport=FakeTransport(brca1_mapping()), clock=fixed_clock
    )
    evaluation, responses = audit.evaluate_brca1(client)
    gates = {g["gate"]: g for g in evaluation["gate_results"]}
    assert gates["G1"]["status"] == UNMEASURED
    assert gates["G2"]["status"] == UNMEASURED
    assert gates["G3"]["status"] == UNMEASURED
    assert gates["G4"]["status"] == UNMEASURED
    assert gates["G5"]["status"] == PASS
    assert evaluation["aggregate_verdict"] == "HOLD"
    assert gates["G1"]["counterexample"]["reason"] == "MUSTACHE_TOAD_ANNOTATION_UNAVAILABLE"
    assert gates["G3"]["counterexample"]["spea"]["brca1_annotated"] is False
    assert gates["G3"]["counterexample"]["spea"]["positive_controls"] == {"BRCA2": True, "TP53": True}
    assert gates["G3"]["counterexample"]["spea"]["syntenic_genes"][0]["symbol"] == "IFI35"
    assert gates["G3"]["counterexample"]["spea"]["syntenic_genes"][1]["symbol"] == "RPL27"
    assert gates["G3"]["counterexample"]["leptobrachium"]["annotation_status"] is None
    assert all(gates[g]["observed"] is None for g in ("G1", "G2", "G3", "G4"))


# ---------------------------------------------------------------------------
# End-to-end audit, receipts, dossier
# ---------------------------------------------------------------------------

def test_end_to_end_audit_emits_verified_ed25519_receipts_and_dossier(tmp_path):
    transport = FakeTransport(all_mapping())
    cache_dir = tmp_path / "cache"
    client = audit.CachedHttpClient(cache_dir=cache_dir, transport=transport, clock=fixed_clock)
    signer = Ed25519Signer(b"\x02" * 32)
    result = audit.run_catalog_audit(
        client=client, signer=signer, timestamp="2026-12-18T00:00:00Z", seal_online=False
    )
    assert result["schema"] == audit.AUDIT_SCHEMA
    assert result["summary"]["conjectures"] == 4
    assert result["summary"]["all_receipts_verified"] is True
    assert result["summary"]["dossier_verdicts"] == {
        "CAT1-CH8-18": "HOLD",
        "CAT1-CH8-04": PASS,
        "CAT1-CH8-14": "HOLD",
        "CAT1-CH8-11": "HOLD",
    }
    assert result["summary"]["gate_statuses"]["CAT1-CH8-04"] == {
        "G1": PASS, "G2": PASS, "G3": PASS, "G4": PASS, "G5": PASS,
    }
    assert result["summary"]["gate_statuses"]["CAT1-CH8-18"]["G3"] == UNMEASURED
    assert len(result["records"]) == 4
    prev = "0" * 64
    for rec in result["records"]:
        receipt = rec["receipt"]
        assert receipt["body"]["prev_hash"] == prev
        assert receipt["body"]["authority"] == "NONE"
        assert receipt["body"]["promotion"] == "HOLD"
        assert receipt["body"]["key_provenance"] == "PROVIDED"
        assert receipt["signer_mode"] == "PROVIDED_KEY"
        valid, errors = verify_receipt(receipt)
        assert valid, errors
        assert rec["receipt_verified"] is True
        prev = receipt["content_hash"]
        if receipt["body"]["dossier_verdict"] == PASS:
            assert receipt["badge_url"] is None
            assert receipt["seal"]["status"] == "OFFLINE_LOCAL_SIGNED"
            assert receipt["seal"]["posted"] is False
        else:
            assert receipt["badge_url"] is None
            assert receipt["seal"]["status"] == "WITHHELD_NOT_READY"
            assert receipt["seal"]["posted"] is False
        assert receipt["body"]["input_hashes"]["dataset_sha256"]
        assert receipt["body"]["input_hashes"]["conjecture_sha256"]
    linc_receipt = result["records"][1]["receipt"]
    assert linc_receipt["body"]["verdict_scope"] == "SEQUENCE_SUBSET_4_TAXA_NO_TRANSLATION_EVIDENCE"
    assert result["summary"]["receipt_hashes"]["CAT1-CH8-04"] == linc_receipt["receipt_hash"]
    assert result["summary"]["content_hashes"]["CAT1-CH8-04"] == linc_receipt["content_hash"]
    assert len({r["receipt"]["receipt_hash"] for r in result["records"]}) == 4

    manifest = result["cache_manifest"]
    assert len(manifest) == len(transport.calls)
    assert result["summary"]["api_cache_records"] == len(manifest)
    for entry in manifest:
        assert entry["url"]
        assert entry["http_status"] == 200
        assert entry["fetched_at_utc"] == "2026-12-18T12:00:00Z"
        assert len(entry["sha256"]) == 64
        assert entry["cache_key_verified"] is True
        body_path = Path(entry["body_path"])
        assert body_path.exists()
        assert hashlib.sha256(body_path.read_bytes()).hexdigest() == entry["sha256"]
        assert Path(entry["meta_file"]).exists()

    html_report = audit.render_catalog_dossier(result)
    assert "<!doctype html>" in html_report.lower()
    for cid in ("CAT1-CH8-18", "CAT1-CH8-04", "CAT1-CH8-14", "CAT1-CH8-11"):
        assert cid in html_report
    for rec in result["records"]:
        assert rec["receipt"]["receipt_hash"] in html_report
        assert rec["evaluation"]["dataset_sha256"] in html_report
    assert "Authority: NONE" in html_report
    assert "Promotion: HOLD" in html_report
    assert "OFFLINE_LOCAL_SIGNED" in html_report or "WITHHELD_NOT_READY" in html_report
    assert "API evidence ledger" in html_report
    assert str(len(manifest)) in html_report or "cached responses" in html_report
    assert "SEQUENCE_SUBSET_4_TAXA_NO_TRANSLATION_EVIDENCE" in html_report
    assert "Badge withheld — online seal required for PASS" in html_report
    assert "workers.dev" not in html_report
    # Offline PASS must not emit a live badge URL.
    assert result["records"][1]["receipt"]["badge_url"] is None
    assert result["records"][0]["receipt"].get("badge_url") is None


def test_offline_catalog_content_hashes_stable_across_runs_chain_uses_content_hash(tmp_path):
    cache_dir = tmp_path / "cache"
    live_client = audit.CachedHttpClient(
        cache_dir=cache_dir, transport=FakeTransport(all_mapping()), clock=fixed_clock
    )
    signer = Ed25519Signer(b"\x04" * 32)
    # Populate cache once, then run offline at two different timestamps.
    audit.run_catalog_audit(
        client=live_client, signer=signer, timestamp="2026-12-18T00:00:00Z", seal_online=False
    )
    r1 = audit.run_catalog_audit(
        client=audit.CachedHttpClient(cache_dir=cache_dir, offline=True),
        signer=signer,
        timestamp="2026-12-19T00:00:00Z",
        seal_online=False,
    )
    r2 = audit.run_catalog_audit(
        client=audit.CachedHttpClient(cache_dir=cache_dir, offline=True),
        signer=signer,
        timestamp="2026-12-20T00:00:00Z",
        seal_online=False,
    )
    assert len(r1["records"]) == len(r2["records"]) == 4
    for a, b in zip(r1["receipts"], r2["receipts"]):
        assert a["content_hash"] == b["content_hash"]
        assert a["receipt_hash"] != b["receipt_hash"]
        assert a["body"]["timestamp_utc"] != b["body"]["timestamp_utc"]
        assert a["badge_url"] is None and b["badge_url"] is None
        assert verify_receipt(a)[0] is True
        assert verify_receipt(b)[0] is True
    # Chain link must be the deterministic content_hash, not the timestamped receipt_hash.
    prev = "0" * 64
    for rec in r1["records"]:
        assert rec["receipt"]["body"]["prev_hash"] == prev
        prev = rec["receipt"]["content_hash"]
    assert r1["records"][1]["receipt"]["body"]["prev_hash"] == r1["records"][0]["receipt"]["content_hash"]
    assert r1["records"][1]["receipt"]["body"]["prev_hash"] != r1["records"][0]["receipt"]["receipt_hash"]
    assert r1["summary"]["content_hashes"] == r2["summary"]["content_hashes"]


def test_html_escaping_and_no_dom_xss(tmp_path):
    payload = "<script>alert(1)</script>"
    assert audit._esc(payload) == "&lt;script&gt;alert(1)&lt;/script&gt;"
    # Sanity-check that the dossier renderer escapes injected strings.
    mapping = all_mapping()
    client = audit.CachedHttpClient(
        cache_dir=tmp_path, transport=FakeTransport(mapping), clock=fixed_clock
    )
    result = audit.run_catalog_audit(
        client=client, signer=Ed25519Signer(b"\x03" * 32), timestamp="2026-12-18T00:00:00Z"
    )
    result["records"][0]["evaluation"]["title"] = payload
    # receipt body title is copied into the dossier via receipt; mutate both to exercise _esc.
    result["records"][0]["receipt"]["body"]["title"] = payload
    html_report = audit.render_catalog_dossier(result)
    assert payload not in html_report
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_report


def test_run_audit_offline_uses_cache_and_never_calls_network(tmp_path):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    # Populate only the SRL gnomAD 429 failure; offline audit must not invent data.
    transport = FakeTransport({
        audit.GNOMAD_URL: (429, "application/json", b'{"error":"rate limit"}'),
    })
    live_client = audit.CachedHttpClient(cache_dir=cache_dir, transport=transport, clock=fixed_clock)
    live_client.request(audit.GNOMAD_URL, method="POST", json_body={"query": audit.SRL_QUERY})

    class FailIfCalled:
        def __call__(self, *args, **kwargs):
            raise AssertionError("offline audit tried network")

    offline_client = audit.CachedHttpClient(
        cache_dir=cache_dir, transport=FailIfCalled(), offline=True, clock=fixed_clock
    )
    result = audit.run_catalog_audit(
        client=offline_client, signer=Ed25519Signer(b"\x04" * 32), timestamp="2026-12-18T00:00:00Z"
    )
    assert result["summary"]["all_receipts_verified"] is True
    assert all(v in ("HOLD", "FALSIFIED") for v in result["summary"]["dossier_verdicts"].values())
    assert result["summary"]["gate_statuses"]["CAT1-CH8-18"]["G1"] == UNMEASURED
    # The cached 429 was still used from disk.
    gnomad_meta = json.loads(next(cache_dir.glob("*.json")).read_text(encoding="utf-8"))
    assert gnomad_meta["http_status"] == 429
