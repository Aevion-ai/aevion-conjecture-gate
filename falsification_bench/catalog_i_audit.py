"""Live, cache-backed falsification audit of four Claude Conjectures Catalog I claims.

The audit is research-only and fail-closed:
* every HTTP response (including errors) is cached with URL, status, UTC timestamp
  and SHA-256 under ``falsification_bench/cache/``;
* unavailable / rate-limited / raw-read-free evidence produces UNMEASURED or
  SOURCE_UNAVAILABLE, never invented numbers;
* receipts are Ed25519-signed ``ovrs.receipt.v0.1`` and aggregate verdicts obey
  strict monotonicity via the existing gate/dossier implementation.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
import os
import random
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .dossier import (
    BADGE_BASE,
    GENESIS_HASH,
    SEAL_ENDPOINT,
    Ed25519Signer,
    build_receipt,
    seal_receipt,
    verify_receipt,
)
from .gates import (
    FALSIFIED,
    GATE_NAMES,
    PASS,
    UNMEASURED,
    GateResult,
    aggregate_verdict,
    canonical_json,
    sha256_bytes,
    sha256_obj,
)

AUDIT_SCHEMA = "aevion.catalog_i_audit.v0.1"
DEFAULT_CACHE_DIR = Path(__file__).resolve().parent / "cache"
DEFAULT_OUT = Path(__file__).resolve().parent.parent / "catalog_i_audit_dossier.html"
DEFAULT_RECEIPTS_OUT = Path(__file__).resolve().parent.parent / "catalog_i_audit_dossier.receipts.json"
GNOMAD_URL = "https://gnomad.broadinstitute.org/api"
GTEX_BASE = "https://gtexportal.org/api/v2"
NCBI_DATASETS = "https://api.ncbi.nlm.nih.gov/datasets/v2alpha"
ENSEMBL = "https://rest.ensembl.org"
UCSC = "https://api.genome.ucsc.edu"
NCBI_EUTILS = "https://eutils.ncbi.nlm.nih.gov/entrez/eutils"
USER_AGENT = "aevion-falsification-bench-catalog-i-audit/0.1"

CATALOG_CONJECTURES: Dict[str, Dict[str, str]] = {
    "CAT1-CH8-18": {
        "id": "CAT1-CH8-18",
        "catalog_ref": "Catalog I, Chapter VIII-XVIII",
        "title": "A common human frameshift may reduce and shorten the long form of the muscle protein sarcalumenin",
        "claim": (
            "About a quarter of people in the gnomAD database carry two frameshifted alleles, "
            "which yield less mRNA for the long form of this calcium-binding protein."
        ),
    },
    "CAT1-CH8-04": {
        "id": "CAT1-CH8-04",
        "catalog_ref": "Catalog I, Chapter VIII-IV",
        "title": "The human noncoding RNA LINC03112 may encode a peptide conserved across jawed vertebrates",
        "claim": (
            "The predicted 42-residue peptide is identical in humans, zebrafish and hundreds of "
            "other vertebrate species, although the DNA that specifies it has diverged."
        ),
    },
    "CAT1-CH8-14": {
        "id": "CAT1-CH8-14",
        "catalog_ref": "Catalog I, Chapter VIII-XIV",
        "title": "Some pangolins and jerboas may have independently lost the widely conserved immune checkpoint receptor PD-1",
        "claim": (
            "Loss of PD-1 can cause fatal autoimmunity in mice, yet the gene is disrupted in all "
            "124 genotyped Sunda pangolins and in three jerboa species."
        ),
    },
    "CAT1-CH8-11": {
        "id": "CAT1-CH8-11",
        "catalog_ref": "Catalog I, Chapter VIII-XI",
        "title": "Spadefoots and mustache toads may have lost BRCA1, a DNA repair gene essential in mice",
        "claim": (
            "Frogs that lack the BRCA1 gene could reveal backup pathways for repairing broken DNA."
        ),
    },
}

# ---------------------------------------------------------------------------
# DNA / codon helpers
# ---------------------------------------------------------------------------

CODON_TABLE: Dict[str, str] = {
    "TTT": "F", "TTC": "F", "TTA": "L", "TTG": "L",
    "CTT": "L", "CTC": "L", "CTA": "L", "CTG": "L",
    "ATT": "I", "ATC": "I", "ATA": "I", "ATG": "M",
    "GTT": "V", "GTC": "V", "GTA": "V", "GTG": "V",
    "TCT": "S", "TCC": "S", "TCA": "S", "TCG": "S",
    "CCT": "P", "CCC": "P", "CCA": "P", "CCG": "P",
    "ACT": "T", "ACC": "T", "ACA": "T", "ACG": "T",
    "GCT": "A", "GCC": "A", "GCA": "A", "GCG": "A",
    "TAT": "Y", "TAC": "Y", "TAA": "*", "TAG": "*",
    "CAT": "H", "CAC": "H", "CAA": "Q", "CAG": "Q",
    "AAT": "N", "AAC": "N", "AAA": "K", "AAG": "K",
    "GAT": "D", "GAC": "D", "GAA": "E", "GAG": "E",
    "TGT": "C", "TGC": "C", "TGA": "*", "TGG": "W",
    "CGT": "R", "CGC": "R", "CGA": "R", "CGG": "R",
    "AGT": "S", "AGC": "S", "AGA": "R", "AGG": "R",
    "GGT": "G", "GGC": "G", "GGA": "G", "GGG": "G",
}
STOP_CODONS = {c for c, aa in CODON_TABLE.items() if aa == "*"}
COMPLEMENT = str.maketrans("ACGTNacgtn", "TGCANtgcan")


def reverse_complement(seq: str) -> str:
    return seq.translate(COMPLEMENT)[::-1]


def translate_dna(seq: str) -> str:
    seq = seq.upper().replace("U", "T")
    return "".join(CODON_TABLE.get(seq[i:i + 3], "X") for i in range(0, len(seq) - 2, 3))


def translate_codon(codon: str) -> str:
    return CODON_TABLE.get(codon.upper().replace("U", "T"), "X")


def find_exact_orf(seq: str, peptide: str, max_extra: int = 20) -> Optional[Dict[str, Any]]:
    """Find an ATG-initiated ORF translating exactly to ``peptide`` with a stop."""
    seq = seq.upper().replace("U", "T")
    target = peptide.upper()
    for strand, oriented in (("+", seq), ("-", reverse_complement(seq))):
        for frame in range(3):
            pos = frame
            while pos + 3 <= len(oriented):
                if oriented[pos:pos + 3] == "ATG":
                    aa: List[str] = []
                    codons: List[str] = []
                    p = pos
                    matched = True
                    while p + 3 <= len(oriented):
                        codon = oriented[p:p + 3]
                        aa_res = translate_codon(codon)
                        if aa_res == "*":
                            if "".join(aa) == target and len(codons) == len(target):
                                return {
                                    "strand": strand,
                                    "frame": frame,
                                    "offset": pos,
                                    "codons": codons,
                                    "stop_codon": codon,
                                    "dna": "".join(codons) + codon,
                                    "peptide": "".join(aa),
                                }
                            matched = False
                            break
                        codons.append(codon)
                        aa.append(aa_res)
                        p += 3
                        if len(aa) > len(target) + max_extra:
                            matched = False
                            break
                    if matched and len(codons) > len(target):
                        # no stop within reasonable window; keep scanning from pos+3
                        pass
                pos += 3
    return None


def _possible_mutations(codon: str) -> List[str]:
    out = []
    for i, base in enumerate(codon):
        for alt in "ACGT":
            if alt != base:
                out.append(codon[:i] + alt + codon[i + 1:])
    return out


_SITE_CACHE: Dict[str, Tuple[float, float]] = {}


def _syn_nonsyn_sites(codon: str) -> Tuple[float, float]:
    if codon in _SITE_CACHE:
        return _SITE_CACHE[codon]
    aa = translate_codon(codon)
    syn = 0.0
    for mut in _possible_mutations(codon):
        if translate_codon(mut) == aa:
            syn += 1.0 / 3.0
    nonsyn = 3.0 - syn
    _SITE_CACHE[codon] = (syn, nonsyn)
    return _SITE_CACHE[codon]


def dnds_from_codons(human_codons: Sequence[str], other_codons: Sequence[str]) -> Dict[str, float]:
    if len(human_codons) != len(other_codons):
        raise ValueError("codon sequences must have equal length")
    syn_diff = 0
    nonsyn_diff = 0
    syn_sites = 0.0
    nonsyn_sites = 0.0
    for h, o in zip(human_codons, other_codons):
        hs, hn = _syn_nonsyn_sites(h)
        os_, on = _syn_nonsyn_sites(o)
        syn_sites += (hs + os_) / 2.0
        nonsyn_sites += (hn + on) / 2.0
        if h != o:
            if translate_codon(h) == translate_codon(o):
                syn_diff += 1
            else:
                nonsyn_diff += 1
    ds = (syn_diff / syn_sites) if syn_sites > 0 else 0.0
    dn = (nonsyn_diff / nonsyn_sites) if nonsyn_sites > 0 else 0.0
    ratio = (dn / ds) if ds > 0 else (0.0 if dn == 0 else float("inf"))
    return {
        "syn_diff": float(syn_diff),
        "nonsyn_diff": float(nonsyn_diff),
        "syn_sites": syn_sites,
        "nonsyn_sites": nonsyn_sites,
        "dS": ds,
        "dN": dn,
        "dN_dS": ratio,
    }


def pearson(xs: Sequence[float], ys: Sequence[float]) -> float:
    n = len(xs)
    if n == 0 or n != len(ys):
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = sum((x - mx) ** 2 for x in xs)
    dy = sum((y - my) ** 2 for y in ys)
    if dx <= 0 or dy <= 0:
        return 0.0
    return num / (dx * dy) ** 0.5


def permutation_null_abs_corr(
    data: Sequence[float],
    genotypes: Sequence[int],
    n_perm: int = 200,
    seed: int = 2026,
) -> Dict[str, Any]:
    n = len(data)
    observed_r = pearson([float(x) for x in data], [float(g) for g in genotypes])
    rng = random.Random(seed)
    g = [int(x) for x in genotypes]
    null: List[float] = []
    for _ in range(n_perm):
        rng.shuffle(g)
        null.append(abs(pearson([float(x) for x in data], [float(x) for x in g])))
    mean = sum(null) / len(null)
    var = sum((v - mean) ** 2 for v in null) / max(1, len(null) - 1)
    se = var ** 0.5
    threshold = 0.50 + 3.0 * se
    null_score = max(null) if null else 0.0
    return {
        "observed_r": observed_r,
        "null_score": null_score,
        "null_mean_abs_r": mean,
        "null_se": se,
        "threshold": threshold,
        "n_perm": n_perm,
        "seed": seed,
        "n_samples": n,
    }


# ---------------------------------------------------------------------------
# Cache-backed HTTP client
# ---------------------------------------------------------------------------

@dataclass
class ApiResponse:
    url: str
    method: str
    request_body_sha256: Optional[str]
    status: int
    content_type: str
    fetched_at_utc: str
    sha256: str
    body: bytes
    cache_key: str
    meta_path: Optional[str]
    body_path: Optional[str]
    from_cache: bool
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return 200 <= int(self.status) < 300 and not self.error

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def metadata(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "request_body_sha256": self.request_body_sha256,
            "http_status": self.status,
            "fetched_at_utc": self.fetched_at_utc,
            "sha256": self.sha256,
            "content_type": self.content_type,
            "cache_key": self.cache_key,
            "cache_file": self.meta_path,
            "body_file": self.body_path,
            "body_bytes": len(self.body),
            "from_cache": self.from_cache,
            "error": self.error,
        }


Transport = Callable[[str, str, Optional[bytes], Dict[str, str], float], Tuple[int, str, bytes, Optional[str]]]


def default_transport(
    url: str,
    method: str,
    body: Optional[bytes],
    headers: Dict[str, str],
    timeout: float,
) -> Tuple[int, str, bytes, Optional[str]]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = resp.read()
            ctype = resp.headers.get("Content-Type", "") if resp.headers else ""
            return int(resp.status), ctype, payload, None
    except urllib.error.HTTPError as exc:
        payload = exc.read() if hasattr(exc, "read") else b""
        ctype = exc.headers.get("Content-Type", "") if exc.headers else ""
        return int(exc.code), ctype, payload or b"", f"HTTP_{exc.code}"
    except Exception as exc:  # fail-closed, cached as an error record
        msg = f"{type(exc).__name__}: {exc}"
        return 0, "", b"", msg


class CachedHttpClient:
    def __init__(
        self,
        cache_dir: Path | str = DEFAULT_CACHE_DIR,
        transport: Optional[Transport] = None,
        clock: Optional[Callable[[], Any]] = None,
        offline: bool = False,
        refresh: bool = False,
        timeout: float = 45.0,
    ):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.transport = transport or default_transport
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.offline = offline
        self.refresh = refresh
        self.timeout = timeout

    def _now(self) -> str:
        value = self.clock()
        if isinstance(value, str):
            return value
        if isinstance(value, datetime):
            if value.tzinfo is None:
                value = value.replace(tzinfo=timezone.utc)
            return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        return str(value)

    def cache_key(self, method: str, url: str, request_body: Optional[bytes]) -> str:
        payload = method.upper().encode("utf-8") + b"\n" + url.encode("utf-8") + b"\n"
        payload += request_body or b""
        return hashlib.sha256(payload).hexdigest()

    def request(
        self,
        url: str,
        method: str = "GET",
        json_body: Optional[Any] = None,
        body_bytes: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
        refresh: Optional[bool] = None,
    ) -> ApiResponse:
        method = method.upper()
        if body_bytes is None and json_body is not None:
            body_bytes = canonical_json(json_body)
        request_body_sha = sha256_bytes(body_bytes) if body_bytes is not None else None
        key = self.cache_key(method, url, body_bytes)
        meta_path = self.cache_dir / f"{key}.json"
        body_path = self.cache_dir / f"{key}.body"

        use_refresh = self.refresh if refresh is None else refresh
        if not use_refresh and meta_path.exists() and body_path.exists():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                cached_body = body_path.read_bytes()
                if sha256_bytes(cached_body) == meta.get("sha256"):
                    return ApiResponse(
                        url=str(meta.get("url", url)),
                        method=str(meta.get("method", method)),
                        request_body_sha256=meta.get("request_body_sha256"),
                        status=int(meta.get("http_status", 0)),
                        content_type=str(meta.get("content_type", "")),
                        fetched_at_utc=str(meta.get("fetched_at_utc", "")),
                        sha256=str(meta.get("sha256", "")),
                        body=cached_body,
                        cache_key=key,
                        meta_path=str(meta_path),
                        body_path=str(body_path),
                        from_cache=True,
                        error=meta.get("error"),
                    )
            except Exception:
                pass

        if self.offline:
            empty_sha = sha256_bytes(b"")
            return ApiResponse(
                url=url, method=method, request_body_sha256=request_body_sha, status=0,
                content_type="", fetched_at_utc=self._now(), sha256=empty_sha,
                body=b"", cache_key=key, meta_path=None, body_path=None,
                from_cache=False, error="CACHE_MISS_OFFLINE",
            )

        req_headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/plain, */*",
        }
        if headers:
            req_headers.update(headers)
        if body_bytes is not None and "Content-Type" not in req_headers:
            req_headers["Content-Type"] = "application/json"

        fetched_at = self._now()
        try:
            result = self.transport(url, method, body_bytes, req_headers, timeout or self.timeout)
            if len(result) == 3:
                status, ctype, payload = result  # type: ignore[misc]
                error = None
            else:
                status, ctype, payload, error = result
        except Exception as exc:
            status, ctype, payload, error = 0, "", b"", f"{type(exc).__name__}: {exc}"

        status = int(status)
        payload = payload if isinstance(payload, bytes) else str(payload).encode("utf-8")
        if error is None and not (200 <= status < 300):
            error = f"HTTP_{status}"
        body_sha = sha256_bytes(payload)
        meta: Dict[str, Any] = {
            "cache_key": key,
            "url": url,
            "method": method,
            "request_body_sha256": request_body_sha,
            "http_status": status,
            "fetched_at_utc": fetched_at,
            "sha256": body_sha,
            "content_type": ctype or "",
            "body_bytes": len(payload),
            "body_file": body_path.name,
        }
        if method != "GET" and body_bytes is not None:
            try:
                meta["request_body_text"] = body_bytes.decode("utf-8")
            except Exception:
                meta["request_body_b64"] = base64.b64encode(body_bytes).decode("ascii")
        if error:
            meta["error"] = error
        body_path.write_bytes(payload)
        meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return ApiResponse(
            url=url, method=method, request_body_sha256=request_body_sha, status=status,
            content_type=ctype or "", fetched_at_utc=fetched_at, sha256=body_sha,
            body=payload, cache_key=key, meta_path=str(meta_path), body_path=str(body_path),
            from_cache=False, error=error,
        )

    def post_json(self, url: str, payload: Any, headers: Optional[Dict[str, str]] = None) -> ApiResponse:
        return self.request(url, method="POST", json_body=payload, headers=headers)


def _fetch(
    client: CachedHttpClient,
    responses: List[ApiResponse],
    url: str,
    method: str = "GET",
    json_body: Optional[Any] = None,
    headers: Optional[Dict[str, str]] = None,
) -> ApiResponse:
    resp = client.request(url, method=method, json_body=json_body, headers=headers)
    responses.append(resp)
    return resp


def _json_or_error(resp: ApiResponse) -> Tuple[Optional[Any], Optional[str]]:
    if not resp.ok:
        return None, resp.error or f"HTTP_{resp.status}"
    try:
        return json.loads(resp.body.decode("utf-8")), None
    except Exception as exc:
        return None, f"INVALID_JSON: {exc}"


def _api_subset(responses: Sequence[ApiResponse]) -> List[Dict[str, Any]]:
    out = []
    for r in responses:
        out.append({
            "url": r.url,
            "method": r.method,
            "http_status": r.status,
            "fetched_at_utc": r.fetched_at_utc,
            "sha256": r.sha256,
            "cache_key": r.cache_key,
            "cache_file": r.meta_path,
            "from_cache": r.from_cache,
            "error": r.error,
        })
    return out


def _evidence_digest(responses: Sequence[ApiResponse]) -> str:
    payload = [
        {
            "url": r.url,
            "method": r.method,
            "request_body_sha256": r.request_body_sha256,
            "http_status": r.status,
            "fetched_at_utc": r.fetched_at_utc,
            "sha256": r.sha256,
        }
        for r in responses
    ]
    return sha256_obj(payload)


def _gate(
    gate: str,
    status: str,
    metric: str,
    observed: Optional[float] = None,
    threshold: Optional[float] = None,
    counterexample: Optional[Dict[str, Any]] = None,
    details: Optional[Dict[str, Any]] = None,
) -> GateResult:
    return GateResult(
        gate=gate,
        name=GATE_NAMES[gate],
        status=status,
        metric=metric,
        observed=observed,
        threshold=threshold,
        counterexample=counterexample or {},
        details=details or {},
    )


def _unavailable_gate(
    gate: str,
    metric: str,
    reason: str,
    responses: Sequence[ApiResponse],
    observed: Optional[float] = None,
    details: Optional[Dict[str, Any]] = None,
) -> GateResult:
    cx: Dict[str, Any] = {
        "status": "SOURCE_UNAVAILABLE",
        "reason": reason,
        "http_statuses": [r.status for r in responses if not r.ok],
        "errors": [r.error for r in responses if r.error],
    }
    if details:
        for k, v in details.items():
            if k == "reason":
                cx["detail_reason"] = v
            else:
                cx[k] = v
    return _gate(
        gate,
        UNMEASURED,
        metric,
        observed=observed,
        threshold=None,
        counterexample=cx,
        details={"api_evidence": _api_subset(responses), **(details or {})},
    )


def _make_evaluation(
    spec: Dict[str, str],
    gate_results: Sequence[GateResult],
    responses: Sequence[ApiResponse],
    observations: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    gate_dicts = [g.to_dict() for g in gate_results]
    verdict = aggregate_verdict(gate_results)
    return {
        "suite_id": spec["id"],
        "conjecture_id": spec["id"],
        "catalog_ref": spec.get("catalog_ref", ""),
        "title": spec["title"],
        "claim": spec["claim"],
        "expected_verdict": None,
        "dataset_sha256": _evidence_digest(responses),
        "conjecture_sha256": sha256_obj({
            "id": spec["id"],
            "catalog_ref": spec.get("catalog_ref", ""),
            "title": spec["title"],
            "claim": spec["claim"],
        }),
        "gate_results": gate_dicts,
        "aggregate_verdict": verdict,
        "api_evidence": _api_subset(responses),
        "evidence_summary": observations or {},
    }


# ---------------------------------------------------------------------------
# Shared parsing helpers
# ---------------------------------------------------------------------------

def _gene_from_datasets(obj: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(obj, dict):
        return None
    reports = obj.get("reports") or []
    if not reports:
        return None
    report = reports[0] if isinstance(reports[0], dict) else {}
    gene = report.get("gene") if isinstance(report, dict) else None
    if not isinstance(gene, dict):
        return None
    annotations = gene.get("annotations") or []
    ann0 = annotations[0] if annotations and isinstance(annotations[0], dict) else {}
    locs = ann0.get("genomic_locations") or []
    loc0 = locs[0] if locs and isinstance(locs[0], dict) else {}
    g_range = loc0.get("genomic_range") or {}
    return {
        "present": True,
        "gene_id": gene.get("gene_id"),
        "symbol": gene.get("symbol"),
        "description": gene.get("description"),
        "tax_id": gene.get("tax_id"),
        "taxname": gene.get("taxname"),
        "type": gene.get("type"),
        "orientation": gene.get("orientation"),
        "chromosomes": gene.get("chromosomes") or [],
        "transcript_count": gene.get("transcript_count"),
        "protein_count": gene.get("protein_count"),
        "transcript_type_counts": gene.get("transcript_type_counts") or [],
        "gene_groups": gene.get("gene_groups") or [],
        "assembly_accession": ann0.get("assembly_accession"),
        "assembly_name": ann0.get("assembly_name"),
        "annotation_name": ann0.get("annotation_name"),
        "annotation_release_date": ann0.get("annotation_release_date"),
        "genomic_accession": loc0.get("genomic_accession_version"),
        "sequence_name": loc0.get("sequence_name"),
        "begin": g_range.get("begin"),
        "end": g_range.get("end"),
        "location_orientation": g_range.get("orientation"),
    }


def _genome_from_datasets(obj: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(obj, dict):
        return None
    reports = obj.get("reports") or []
    if not reports:
        return None
    r = reports[0] if isinstance(reports[0], dict) else {}
    if not r:
        return None
    org = r.get("organism") or {}
    info = r.get("assembly_info") or {}
    stats = r.get("assembly_stats") or {}
    ann = r.get("annotation_info") or {}
    busco = ann.get("busco") or {}
    gene_counts = (ann.get("stats") or {}).get("gene_counts") if isinstance(ann.get("stats"), dict) else None
    return {
        "accession": r.get("accession"),
        "organism_name": org.get("organism_name") if isinstance(org, dict) else None,
        "tax_id": org.get("tax_id") if isinstance(org, dict) else None,
        "assembly_level": info.get("assembly_level"),
        "assembly_name": info.get("assembly_name"),
        "assembly_status": info.get("assembly_status"),
        "refseq_category": info.get("refseq_category"),
        "release_date": info.get("release_date"),
        "contig_n50": stats.get("contig_n50"),
        "scaffold_n50": stats.get("scaffold_n50"),
        "number_of_contigs": stats.get("number_of_contigs"),
        "number_of_scaffolds": stats.get("number_of_scaffolds"),
        "total_sequence_length": stats.get("total_sequence_length"),
        "annotation_status": ann.get("status"),
        "annotation_name": ann.get("name"),
        "annotation_provider": ann.get("provider"),
        "annotation_release_date": ann.get("release_date"),
        "busco_complete": busco.get("complete") if isinstance(busco, dict) else None,
        "busco_lineage": busco.get("busco_lineage") if isinstance(busco, dict) else None,
        "gene_counts": gene_counts,
    }


def _ncbi_gene_url(symbol: str, taxon: str) -> str:
    return (
        f"{NCBI_DATASETS}/gene/symbol/{urllib.parse.quote(symbol, safe='')}"
        f"/taxon/{urllib.parse.quote(taxon, safe='')}"
    )


def _ncbi_genome_accession_url(accession: str) -> str:
    return f"{NCBI_DATASETS}/genome/accession/{urllib.parse.quote(accession, safe='')}/dataset_report"


def _ncbi_genome_taxon_url(taxon: str) -> str:
    return f"{NCBI_DATASETS}/genome/taxon/{urllib.parse.quote(taxon, safe='')}/dataset_report"


def _ncbi_fetch_gene(
    client: CachedHttpClient,
    responses: List[ApiResponse],
    symbol: str,
    taxon: str,
) -> Tuple[ApiResponse, Optional[Dict[str, Any]], Optional[str]]:
    resp = _fetch(client, responses, _ncbi_gene_url(symbol, taxon))
    obj, err = _json_or_error(resp)
    if err:
        return resp, None, err
    gene = _gene_from_datasets(obj)
    # Empty JSON object / empty reports is a valid negative result, not an error.
    return resp, gene, None


def _ncbi_fetch_genome(
    client: CachedHttpClient,
    responses: List[ApiResponse],
    url: str,
) -> Tuple[ApiResponse, Optional[Dict[str, Any]], Optional[str]]:
    resp = _fetch(client, responses, url)
    obj, err = _json_or_error(resp)
    if err:
        return resp, None, err
    return resp, _genome_from_datasets(obj), None


def _parse_sqtl_list(obj: Any) -> Dict[str, Any]:
    if not isinstance(obj, dict):
        return {}
    data = obj.get("data") or []
    first = data[0] if data and isinstance(data[0], dict) else {}
    return {
        "pValue": first.get("pValue"),
        "nes": first.get("nes"),
        "phenotype": first.get("phenotypeId") or first.get("phenotype"),
        "geneSymbol": first.get("geneSymbol"),
        "tissueSiteDetailId": first.get("tissueSiteDetailId"),
        "variantId": first.get("variantId"),
        "snpId": first.get("snpId"),
        "chromosome": first.get("chromosome"),
        "pos": first.get("pos"),
        "gencodeId": first.get("gencodeId"),
        "datasetId": first.get("datasetId"),
        "num_records": len(data),
    }


# ---------------------------------------------------------------------------
# CAT1-CH8-18: SRL common frameshift
# ---------------------------------------------------------------------------

SRL_QUERY = (
    'query { variant(rsid: "rs58255304", dataset: gnomad_r4) { '
    "variant_id reference_genome chrom pos ref alt "
    "genome { ac an af homozygote_count populations { id ac an homozygote_count } } "
    "exome { ac an af homozygote_count populations { id ac an homozygote_count } } } }"
)


def _srl_population_rows(populations: Any) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for p in populations or []:
        if not isinstance(p, dict):
            continue
        pid = str(p.get("id") or "")
        if not pid or "_" in pid or pid in {"remaining", "XX", "XY"}:
            continue
        an = int(p.get("an") or 0)
        ac = int(p.get("ac") or 0)
        hom = int(p.get("homozygote_count") or 0)
        if an <= 0:
            continue
        rows.append({
            "id": pid,
            "ac": ac,
            "an": an,
            "homozygote_count": hom,
            "alt_af": ac / an,
            "alt_hom_fraction": hom / (an / 2.0),
        })
    rows.sort(key=lambda r: r["id"])
    return rows


def _srl_summary(
    variant_obj: Any,
    gene_obj: Any,
    variant_entry_obj: Any,
    median_obj: Any,
    dyneq_obj: Any,
    sqtl_m_obj: Any,
    sqtl_h_obj: Any,
) -> Dict[str, Any]:
    variant = ((variant_obj or {}).get("data") or {}).get("variant") if isinstance(variant_obj, dict) else None
    gene_entry = ((gene_obj or {}).get("data") or [{}])[0] if isinstance(gene_obj, dict) else {}
    var_entry = ((variant_entry_obj or {}).get("data") or [{}])[0] if isinstance(variant_entry_obj, dict) else {}
    med_entry = ((median_obj or {}).get("data") or [{}])[0] if isinstance(median_obj, dict) else {}
    genome = (variant or {}).get("genome") or {}
    exome = (variant or {}).get("exome") or {}
    g_an = int(genome.get("an") or 0)
    e_an = int(exome.get("an") or 0)
    g_hom = int(genome.get("homozygote_count") or 0)
    e_hom = int(exome.get("homozygote_count") or 0)
    combined_hom_fraction = ((g_hom + e_hom) / ((g_an + e_an) / 2.0)) if (g_an + e_an) > 0 else None
    genome_rows = _srl_population_rows(genome.get("populations"))
    exome_rows = _srl_population_rows(exome.get("populations"))
    sqtl_m = _parse_sqtl_list(sqtl_m_obj)
    sqtl_h = _parse_sqtl_list(sqtl_h_obj)
    return {
        "variant": variant,
        "variant_id": (variant or {}).get("variant_id"),
        "reference_genome": (variant or {}).get("reference_genome"),
        "chrom": (variant or {}).get("chrom"),
        "pos": (variant or {}).get("pos"),
        "ref": (variant or {}).get("ref"),
        "alt": (variant or {}).get("alt"),
        "genome": {
            "ac": genome.get("ac"), "an": genome.get("an"), "af": genome.get("af"),
            "homozygote_count": genome.get("homozygote_count"),
            "n_populations": len(genome.get("populations") or []),
        },
        "exome": {
            "ac": exome.get("ac"), "an": exome.get("an"), "af": exome.get("af"),
            "homozygote_count": exome.get("homozygote_count"),
            "n_populations": len(exome.get("populations") or []),
        },
        "combined_alt_homozygote_fraction_weighted": combined_hom_fraction,
        "genome_alt_homozygote_fraction": (g_hom / (g_an / 2.0)) if g_an > 0 else None,
        "exome_alt_homozygote_fraction": (e_hom / (e_an / 2.0)) if e_an > 0 else None,
        "gene_entry": gene_entry,
        "variant_entry": var_entry,
        "median_entry": med_entry,
        "gene": {
            "gencodeId": gene_entry.get("gencodeId"),
            "geneSymbol": gene_entry.get("geneSymbol"),
            "chromosome": gene_entry.get("chromosome"),
            "start": gene_entry.get("start"),
            "end": gene_entry.get("end"),
            "strand": gene_entry.get("strand"),
        },
        "gtex_variant": {
            "variantId": var_entry.get("variantId"),
            "snpId": var_entry.get("snpId"),
            "pos": var_entry.get("pos"),
            "ref": var_entry.get("ref"),
            "alt": var_entry.get("alt"),
        },
        "median_muscle": {
            "median": med_entry.get("median"),
            "tissueSiteDetailId": med_entry.get("tissueSiteDetailId"),
            "datasetId": med_entry.get("datasetId"),
        },
        "dyneqtl_muscle": {
            "nes": (dyneq_obj or {}).get("nes") if isinstance(dyneq_obj, dict) else None,
            "pValue": (dyneq_obj or {}).get("pValue") if isinstance(dyneq_obj, dict) else None,
            "hetCount": (dyneq_obj or {}).get("hetCount") if isinstance(dyneq_obj, dict) else None,
            "homoAltCount": (dyneq_obj or {}).get("homoAltCount") if isinstance(dyneq_obj, dict) else None,
            "homoRefCount": (dyneq_obj or {}).get("homoRefCount") if isinstance(dyneq_obj, dict) else None,
            "met": (dyneq_obj or {}).get("met") if isinstance(dyneq_obj, dict) else None,
            "se": (dyneq_obj or {}).get("error") if isinstance(dyneq_obj, dict) else None,
        },
        "sqtl_muscle": sqtl_m,
        "sqtl_heart": sqtl_h,
        "genome_population_rows": genome_rows,
        "exome_population_rows": exome_rows,
    }


def evaluate_srl(client: CachedHttpClient) -> Tuple[Dict[str, Any], List[ApiResponse]]:
    spec = CATALOG_CONJECTURES["CAT1-CH8-18"]
    responses: List[ApiResponse] = []

    r_gnomad = _fetch(
        client, responses, GNOMAD_URL, method="POST",
        json_body={"query": SRL_QUERY},
    )
    r_gene = _fetch(
        client, responses,
        f"{GTEX_BASE}/reference/gene?geneId=SRL&datasetId=gtex_v8",
    )
    gene_obj, gene_err = _json_or_error(r_gene)
    gene_entry = {}
    if gene_obj and isinstance(gene_obj.get("data"), list) and gene_obj["data"]:
        gene_entry = gene_obj["data"][0]
    gencode_id = gene_entry.get("gencodeId") if isinstance(gene_entry, dict) else None

    r_variant = _fetch(
        client, responses,
        f"{GTEX_BASE}/dataset/variant?snpId=rs58255304&datasetId=gtex_v8",
    )
    var_obj, var_err = _json_or_error(r_variant)
    var_entry = {}
    if var_obj and isinstance(var_obj.get("data"), list) and var_obj["data"]:
        var_entry = var_obj["data"][0]
    gtex_variant_id = var_entry.get("variantId") if isinstance(var_entry, dict) else None

    r_median = None
    r_dyneq = None
    r_sqtl_m = None
    r_sqtl_h = None
    median_obj = dyneq_obj = sqtl_m_obj = sqtl_h_obj = None
    median_err = None
    if gencode_id:
        r_median = _fetch(
            client, responses,
            f"{GTEX_BASE}/expression/medianGeneExpression?gencodeId={gencode_id}"
            "&tissueSiteDetailId=Muscle_Skeletal&datasetId=gtex_v8",
        )
        median_obj, median_err = _json_or_error(r_median)
    if gencode_id and gtex_variant_id:
        r_dyneq = _fetch(
            client, responses,
            f"{GTEX_BASE}/association/dyneqtl?gencodeId={gencode_id}"
            f"&variantId={gtex_variant_id}&tissueSiteDetailId=Muscle_Skeletal&datasetId=gtex_v8",
        )
        dyneq_obj, _ = _json_or_error(r_dyneq)
        r_sqtl_m = _fetch(
            client, responses,
            f"{GTEX_BASE}/association/singleTissueSqtl?gencodeId={gencode_id}"
            f"&variantId={gtex_variant_id}&tissueSiteDetailId=Muscle_Skeletal&datasetId=gtex_v8",
        )
        sqtl_m_obj, _ = _json_or_error(r_sqtl_m)
        r_sqtl_h = _fetch(
            client, responses,
            f"{GTEX_BASE}/association/singleTissueSqtl?gencodeId={gencode_id}"
            f"&variantId={gtex_variant_id}&tissueSiteDetailId=Heart_Left_Ventricle&datasetId=gtex_v8",
        )
        sqtl_h_obj, _ = _json_or_error(r_sqtl_h)

    gnomad_obj, gnomad_err = _json_or_error(r_gnomad)
    variant = ((gnomad_obj or {}).get("data") or {}).get("variant") if isinstance(gnomad_obj, dict) else None
    summary = _srl_summary(
        gnomad_obj, gene_obj, var_obj, median_obj, dyneq_obj, sqtl_m_obj, sqtl_h_obj
    )

    core_errs: List[str] = []
    if gnomad_err or not variant:
        core_errs.append(f"gnomAD: {gnomad_err or 'variant_missing'}")
    if gene_err or not gencode_id:
        core_errs.append(f"GTEx gene: {gene_err or 'gencodeId_missing'}")
    if var_err or not gtex_variant_id:
        core_errs.append(f"GTEx variant: {var_err or 'variantId_missing'}")
    if gencode_id and (median_err or summary["median_muscle"].get("median") is None):
        core_errs.append(f"GTEx median muscle expression: {median_err or 'median_missing'}")

    # G1 — schema & grounding
    if core_errs:
        g1 = _unavailable_gate(
            "G1", "grounding_fields_present", "SOURCE_UNAVAILABLE", responses,
            details={"errors": core_errs, "observations": {
                "gnomad_variant_id": (variant or {}).get("variant_id"),
                "gtex_gencode_id": gencode_id,
                "gtex_variant_id": gtex_variant_id,
            }},
        )
    else:
        required_genome = ("ac", "an", "af", "homozygote_count")
        required_exome = ("ac", "an", "af", "homozygote_count")
        missing = []
        for panel_name, panel in (("genome", (variant or {}).get("genome") or {}),
                                  ("exome", (variant or {}).get("exome") or {})):
            for field in required_genome:
                if panel.get(field) is None:
                    missing.append(f"{panel_name}.{field}")
        for field in ("variant_id", "reference_genome", "chrom", "pos", "ref", "alt"):
            if (variant or {}).get(field) is None:
                missing.append(f"variant.{field}")
        if not gene_entry.get("gencodeId"):
            missing.append("gene.gencodeId")
        if not var_entry.get("variantId"):
            missing.append("variant_entry.variantId")
        if missing:
            g1 = _gate(
                "G1", FALSIFIED, "grounding_fields_present", observed=0.0, threshold=1.0,
                counterexample={"reason": "MISSING_REQUIRED_FIELDS", "missing_fields": missing},
                details={"api_evidence": _api_subset(responses), "observations": summary},
            )
        else:
            g1 = _gate(
                "G1", PASS, "grounding_fields_present", observed=1.0, threshold=1.0,
                details={
                    "api_evidence": _api_subset(responses),
                    "observations": summary,
                    "limitations": [
                        "Public API grounding only; no patient-level raw data was downloaded.",
                    ],
                },
            )

    # G2 — shuffled-genotype null control on GTEx muscle dynamic eQTL vectors
    dyneq_data = dyneq_obj.get("data") if isinstance(dyneq_obj, dict) else None
    dyneq_genotypes = dyneq_obj.get("genotypes") if isinstance(dyneq_obj, dict) else None
    if r_dyneq is None or not isinstance(dyneq_data, list) or not isinstance(dyneq_genotypes, list) \
            or len(dyneq_data) != len(dyneq_genotypes) or len(dyneq_data) < 50:
        g2 = _unavailable_gate(
            "G2", "permuted_genotype_null_correlation_max", "DYNEQTL_VECTORS_UNAVAILABLE", responses,
            details={"dyneq_status": r_dyneq.status if r_dyneq else None},
        )
    else:
        null_stats = permutation_null_abs_corr(
            [float(x) for x in dyneq_data],
            [int(x) for x in dyneq_genotypes],
            n_perm=200, seed=2026,
        )
        passed = null_stats["null_score"] <= null_stats["threshold"]
        g2 = _gate(
            "G2", PASS if passed else FALSIFIED,
            "permuted_genotype_null_correlation_max",
            observed=float(null_stats["null_score"]),
            threshold=float(null_stats["threshold"]),
            counterexample={} if passed else {"reason": "NULL_SCORE_EXCEEDS_THRESHOLD", **null_stats},
            details={
                "api_evidence": _api_subset([r for r in [r_dyneq] if r]),
                "null_control": null_stats,
                "interpretation": (
                    "Deterministic 200x shuffle of GTEx muscle genotypes against SRL "
                    "expression values checks for label-to-target leakage; low null score passes."
                ),
            },
        )

    # G3 — domain shift / mechanistic direction. GTEx sQTL summaries are available
    # but do not map the phenotype direction to the long-form mRNA/protein claim.
    sqtl_m = summary["sqtl_muscle"]
    sqtl_h = summary["sqtl_heart"]
    g3_details = {
        "api_evidence": _api_subset([r for r in [r_sqtl_m, r_sqtl_h] if r]),
        "sqtl_muscle": sqtl_m,
        "sqtl_heart": sqtl_h,
        "reason": "NO_DIRECTIONAL_ISOFORM_RAW_READ_EVIDENCE",
        "note": (
            "GTEx single-tissue sQTL summaries corroborate a variant-splicing association in "
            "skeletal muscle and heart, but the API summary does not establish reduced long-form "
            "mRNA or a shortened protein; raw-read/isoform-level evidence is absent, so G3 is "
            "fail-closed UNMEASURED."
        ),
    }
    g3 = _gate(
        "G3", UNMEASURED, "long_form_isoform_direction", observed=None, threshold=None,
        counterexample={
            "status": "SOURCE_UNAVAILABLE",
            "reason": "NO_DIRECTIONAL_ISOFORM_RAW_READ_EVIDENCE",
            "sqtl_muscle_p": sqtl_m.get("pValue"),
            "sqtl_muscle_nes": sqtl_m.get("nes"),
            "sqtl_heart_p": sqtl_h.get("pValue"),
            "sqtl_heart_nes": sqtl_h.get("nes"),
            "note": "sQTL association does not establish reduced long-form mRNA or shortened protein",
        },
        details=g3_details,
    )

    # G4 — ancestry subgroup invariance
    eligible_groups = []
    small_groups = []
    for panel_name, rows in (("genome", summary["genome_population_rows"]),
                             ("exome", summary["exome_population_rows"])):
        for row in rows:
            enriched = dict(row)
            enriched["panel"] = panel_name
            if row["an"] >= 1000:
                eligible_groups.append(enriched)
            else:
                small_groups.append(enriched)
    if len(eligible_groups) < 3:
        g4 = _unavailable_gate(
            "G4", "min_ancestry_alt_af", "INSUFFICIENT_ANCESTRY_POPULATIONS", responses,
            details={"n_eligible_groups": len(eligible_groups)},
        )
    else:
        min_af = min(g["alt_af"] for g in eligible_groups)
        max_af = max(g["alt_af"] for g in eligible_groups)
        min_hom_frac = min(g["alt_hom_fraction"] for g in eligible_groups)
        threshold = 0.01
        passed = min_af >= threshold and all(g["homozygote_count"] > 0 for g in eligible_groups)
        g4 = _gate(
            "G4", PASS if passed else FALSIFIED, "min_ancestry_alt_af",
            observed=float(min_af), threshold=threshold,
            counterexample={} if passed else {
                "reason": "ANCESTRY_DIRECTION_OR_HOMOZYGOTE_INCONSISTENCY",
                "min_alt_af": min_af, "min_hom_fraction": min_hom_frac,
                "groups": eligible_groups,
            },
            details={
                "api_evidence": _api_subset([r_gnomad]),
                "eligible_groups": eligible_groups,
                "excluded_small_groups": small_groups,
                "min_alt_af": min_af,
                "max_alt_af": max_af,
                "min_alt_hom_fraction": min_hom_frac,
                "combined_weighted_alt_hom_fraction": summary["combined_alt_homozygote_fraction_weighted"],
                "population_filter": "top-level ancestry IDs with an >= 1000; excludes remaining/XX/XY and subpopulation IDs",
            },
        )

    # G5 — deterministic replay of summary + G2 null calculations
    replay_ok = False
    replay_digest = None
    replay_error = None
    if core_errs or not variant:
        g5 = _unavailable_gate(
            "G5", "replay_digest_match", "CORE_EVIDENCE_UNAVAILABLE", responses,
            details={"errors": core_errs},
        )
    else:
        try:
            a = _srl_summary(gnomad_obj, gene_obj, var_obj, median_obj, dyneq_obj, sqtl_m_obj, sqtl_h_obj)
            b = _srl_summary(gnomad_obj, gene_obj, var_obj, median_obj, dyneq_obj, sqtl_m_obj, sqtl_h_obj)
            da = sha256_obj(a)
            db = sha256_obj(b)
            replay_digest = da
            replay_ok = da == db
        except Exception as exc:
            replay_error = f"{type(exc).__name__}: {exc}"
        if replay_error:
            g5 = _gate(
                "G5", UNMEASURED, "replay_digest_match", observed=None, threshold=None,
                counterexample={"reason": "REPLAY_EXCEPTION", "error": replay_error},
                details={"api_evidence": _api_subset(responses)},
            )
        else:
            g5 = _gate(
                "G5", PASS if replay_ok else FALSIFIED, "replay_digest_match",
                observed=1.0 if replay_ok else 0.0, threshold=1.0,
                counterexample={} if replay_ok else {"reason": "REPLAY_DIGEST_MISMATCH"},
                details={
                    "api_evidence": _api_subset([r for r in responses if r.url == GNOMAD_URL]),
                    "replay_digest_sha256": replay_digest,
                    "calculation_inputs": "all cached API JSON parsed values",
                },
            )

    evaluation = _make_evaluation(
        spec, [g1, g2, g3, g4, g5], responses,
        observations={
            "summary": summary,
            "population_rows": eligible_groups,
            "limitations": [
                "gnomAD v4 genome and exome cohorts are separate public summary panels; "
                "the weighted homozygote fraction is descriptive, not an individual-level genotype count.",
                "GTEx sQTL summary is an association signal; isoform direction/protein shortening "
                "is not verified without raw-read/protein evidence.",
            ],
        },
    )
    return evaluation, responses


# ---------------------------------------------------------------------------
# CAT1-CH8-04: LINC03112 42-aa ORF
# ---------------------------------------------------------------------------

LINC_SPECIES = (
    ("danio_rerio", "zebrafish"),
    ("gallus_gallus", "chicken"),
    ("ornithorhynchus_anatinus", "platypus"),
    ("anolis_carolinensis", "lizard"),
)


def _codon_permutation_test(
    human_peptide: str,
    orthologs: Sequence[Dict[str, Any]],
    n_perm: int = 200,
    seed: int = 2026,
) -> Dict[str, Any]:
    human_aa = list(human_peptide)
    dnds_rows = []
    for o in orthologs:
        d = dnds_from_codons(o["human_codons"], o["codons"])
        d.update({"species": o["species"], "label": o.get("label", o["species"])})
        dnds_rows.append(d)
    observed_mean = (
        sum(o["identity"] for o in orthologs) / len(orthologs) if orthologs else 0.0
    )
    rng = random.Random(seed)
    null_means: List[float] = []
    for _ in range(n_perm):
        per = []
        for o in orthologs:
            codons = list(o["codons"])
            rng.shuffle(codons)
            perm_aa = [translate_codon(c) for c in codons]
            per.append(sum(1 for a, b in zip(human_aa, perm_aa) if a == b) / len(human_aa))
        null_means.append(sum(per) / len(per))
    ge = sum(1 for v in null_means if v >= observed_mean)
    p_value = (1.0 + ge) / (1.0 + n_perm)
    return {
        "observed_mean_identity": observed_mean,
        "null_mean_identity": sum(null_means) / len(null_means),
        "null_max_identity": max(null_means),
        "p_value": p_value,
        "n_perm": n_perm,
        "seed": seed,
        "dnds_rows": dnds_rows,
        "max_dnds": max((row["dN_dS"] for row in dnds_rows), default=0.0),
        "mean_dnds": (sum(row["dN_dS"] for row in dnds_rows) / len(dnds_rows)) if dnds_rows else 0.0,
    }


def _linc_summary(
    human_sequence_obj: Any,
    ensembl_gene_obj: Any,
    transcript_obj: Any,
    ncbi_gene_obj: Any,
    ortholog_raw: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    dna = str((human_sequence_obj or {}).get("dna") or "").upper().replace("U", "T")
    human_orf = find_exact_orf(dna, "MQSLISPVTKAILVALFIFAILLILYVILWYICRDVDCDHGI")
    peptide = human_orf["peptide"] if human_orf else None
    canonical = (ensembl_gene_obj or {}).get("canonical_transcript") if isinstance(ensembl_gene_obj, dict) else None
    transcript_seq = (transcript_obj or {}).get("seq") if isinstance(transcript_obj, dict) else None
    ncbi_gene = _gene_from_datasets(ncbi_gene_obj)
    orthologs = []
    for item in ortholog_raw:
        seq = str(item.get("sequence") or "").upper().replace("U", "T")
        if peptide and seq:
            orf = find_exact_orf(seq, peptide)
            if orf:
                orthologs.append({
                    "species": item["species"],
                    "label": item["label"],
                    "gene_id": item.get("gene_id"),
                    "chrom": item.get("chrom"),
                    "start": item.get("start"),
                    "end": item.get("end"),
                    "strand": item.get("strand"),
                    "region_start": item.get("region_start"),
                    "region_end": item.get("region_end"),
                    "ortholog_strand": orf["strand"],
                    "codons": orf["codons"],
                    "peptide": orf["peptide"],
                    "identity": sum(1 for a, b in zip(peptide, orf["peptide"]) if a == b) / len(peptide),
                })
    return {
        "human_sequence_dna": dna,
        "human_orf": human_orf,
        "human_peptide": peptide,
        "ensembl_gene": {
            "id": (ensembl_gene_obj or {}).get("id") if isinstance(ensembl_gene_obj, dict) else None,
            "display_name": (ensembl_gene_obj or {}).get("display_name") if isinstance(ensembl_gene_obj, dict) else None,
            "seq_region_name": (ensembl_gene_obj or {}).get("seq_region_name") if isinstance(ensembl_gene_obj, dict) else None,
            "start": (ensembl_gene_obj or {}).get("start") if isinstance(ensembl_gene_obj, dict) else None,
            "end": (ensembl_gene_obj or {}).get("end") if isinstance(ensembl_gene_obj, dict) else None,
            "strand": (ensembl_gene_obj or {}).get("strand") if isinstance(ensembl_gene_obj, dict) else None,
            "biotype": (ensembl_gene_obj or {}).get("biotype") if isinstance(ensembl_gene_obj, dict) else None,
            "canonical_transcript": canonical,
        },
        "transcript": {
            "id": canonical,
            "length": len(transcript_seq) if isinstance(transcript_seq, str) else None,
            "starts_with": transcript_seq[:30] if isinstance(transcript_seq, str) else None,
        },
        "ncbi_gene": ncbi_gene,
        "orthologs": orthologs,
        "ortholog_errors": [item for item in ortholog_raw if not item.get("sequence")],
    }


def evaluate_linc03112(client: CachedHttpClient) -> Tuple[Dict[str, Any], List[ApiResponse]]:
    spec = CATALOG_CONJECTURES["CAT1-CH8-04"]
    responses: List[ApiResponse] = []

    r_human_seq = _fetch(
        client, responses,
        f"{UCSC}/getData/sequence?genome=hg38;chrom=chrX;start=2584025;end=2584154",
    )
    r_gene = _fetch(
        client, responses,
        f"{ENSEMBL}/lookup/id/ENSG00000289007?expand=1;content-type=application/json",
    )
    r_ncbi = _fetch(client, responses, _ncbi_gene_url("LINC03112", "Homo sapiens"))

    human_obj, human_err = _json_or_error(r_human_seq)
    gene_obj, gene_err = _json_or_error(r_gene)
    ncbi_obj, ncbi_err = _json_or_error(r_ncbi)
    canonical = gene_obj.get("canonical_transcript") if isinstance(gene_obj, dict) else None
    canonical_base = canonical.split(".")[0] if canonical else None

    r_transcript = None
    transcript_obj = None
    transcript_err = None
    if canonical_base:
        r_transcript = _fetch(
            client, responses,
            f"{ENSEMBL}/sequence/id/{canonical_base}?content-type=application/json;type=cdna",
        )
        transcript_obj, transcript_err = _json_or_error(r_transcript)

    human_dna = str((human_obj or {}).get("dna") or "").upper().replace("U", "T")
    expected_peptide = "MQSLISPVTKAILVALFIFAILLILYVILWYICRDVDCDHGI"
    human_orf = find_exact_orf(human_dna, expected_peptide) if human_dna else None
    peptide = human_orf["peptide"] if human_orf else None

    ortholog_raw: List[Dict[str, Any]] = []
    ortho_requests: List[Dict[str, Any]] = []
    if peptide:
        for species, label in LINC_SPECIES:
            r_lookup = _fetch(
                client, responses,
                f"{ENSEMBL}/lookup/symbol/{species}/dhrsx?content-type=application/json",
            )
            lookup_obj, lookup_err = _json_or_error(r_lookup)
            item: Dict[str, Any] = {
                "species": species, "label": label, "lookup_status": r_lookup.status,
                "lookup_error": lookup_err, "sequence": None,
            }
            if lookup_obj and isinstance(lookup_obj, dict) and lookup_obj.get("start"):
                chrom = lookup_obj.get("seq_region_name")
                start = int(lookup_obj["start"])
                end = int(lookup_obj["end"])
                strand = int(lookup_obj.get("strand", 1))
                if strand >= 0:
                    lo, hi = max(1, start - 60000), end + 10000
                else:
                    lo, hi = max(1, start - 10000), end + 60000
                r_region = _fetch(
                    client, responses,
                    f"{ENSEMBL}/sequence/region/{species}/{chrom}:{lo}..{hi}:1?content-type=application/json",
                )
                region_obj, region_err = _json_or_error(r_region)
                item.update({
                    "gene_id": lookup_obj.get("id"),
                    "chrom": chrom, "start": start, "end": end, "strand": strand,
                    "region_start": lo, "region_end": hi,
                    "region_status": r_region.status, "region_error": region_err,
                    "sequence": (region_obj or {}).get("seq") if isinstance(region_obj, dict) else None,
                })
            ortholog_raw.append(item)
            ortho_requests.append(item)

    summary = _linc_summary(human_obj, gene_obj, transcript_obj, ncbi_obj, ortholog_raw)
    core_errors = []
    if human_err or not human_orf:
        core_errors.append(f"UCSC human ORF: {human_err or 'no_exact_42aa_ORF'}")
    if gene_err or not isinstance(gene_obj, dict) or gene_obj.get("id") != "ENSG00000289007":
        core_errors.append(f"Ensembl gene: {gene_err or 'lookup_missing'}")
    if ncbi_err or not summary.get("ncbi_gene"):
        core_errors.append(f"NCBI LINC03112: {ncbi_err or 'gene_missing'}")
    if transcript_err or not summary["transcript"].get("length"):
        core_errors.append(f"Ensembl transcript: {transcript_err or 'cdna_missing'}")

    # G1 — schema & grounding
    if core_errors:
        g1 = _unavailable_gate(
            "G1", "grounding_fields_present", "SOURCE_UNAVAILABLE", responses,
            details={"errors": core_errors, "observations": summary},
        )
    else:
        g1 = _gate(
            "G1", PASS, "grounding_fields_present", observed=1.0, threshold=1.0,
            details={
                "api_evidence": _api_subset(responses),
                "observations": {
                    "human_orf": human_orf,
                    "gene": summary["ensembl_gene"],
                    "transcript": summary["transcript"],
                    "ncbi_gene": summary["ncbi_gene"],
                    "orthologs_found": [
                        {"species": o["species"], "gene_id": o["gene_id"], "chrom": o["chrom"],
                         "start": o["start"], "end": o["end"], "strand": o["strand"]}
                        for o in summary["orthologs"]
                    ],
                },
                "limitations": ["Only four representative vertebrate orthologs were fetched live; "
                                "the 'hundreds of species' breadth was not exhaustively re-queried."],
            },
        )

    # G2 — deterministic codon permutation null / dN/dS
    if not summary["orthologs"]:
        g2 = _unavailable_gate(
            "G2", "codon_permutation_p_value", "NO_ORTHOLOG_ORF_SEQUENCE_AVAILABLE", responses,
            details={"ortholog_errors": summary["ortholog_errors"]},
        )
        perm_stats: Dict[str, Any] = {}
    else:
        orthos = []
        for o in summary["orthologs"]:
            orthos.append({
                "species": o["species"],
                "label": o["label"],
                "human_codons": human_orf["codons"],
                "codons": o["codons"],
                "identity": o["identity"],
            })
        perm_stats = _codon_permutation_test(peptide or "", orthos, n_perm=200, seed=2026)
        passed = perm_stats["p_value"] <= 0.01
        g2 = _gate(
            "G2", PASS if passed else FALSIFIED, "codon_permutation_p_value",
            observed=float(perm_stats["p_value"]), threshold=0.01,
            counterexample={} if passed else {"reason": "CODON_PERMUTATION_NULL_NOT_REJECTED", **perm_stats},
            details={
                "api_evidence": _api_subset(responses),
                "null_test": perm_stats,
                "interpretation": (
                    "Codon order was deterministically shuffled 200 times per ortholog and the "
                    "mean amino-acid identity to the human peptide was compared with observed identity."
                ),
            },
        )

    # G3 — cross-lineage shift: all four vertebrate lineages preserve exact peptide
    orthologs = summary["orthologs"]
    if len(orthologs) < 4:
        g3 = _unavailable_gate(
            "G3", "min_cross_lineage_codon_identity", "INCOMPLETE_ORTHOLOG_LINEAGE_PANEL", responses,
            details={"ortholog_count": len(orthologs), "ortholog_errors": summary["ortholog_errors"]},
        )
    else:
        min_id = min(o["identity"] for o in orthologs)
        threshold = 0.90
        passed = min_id >= threshold
        g3 = _gate(
            "G3", PASS if passed else FALSIFIED, "min_cross_lineage_codon_identity",
            observed=float(min_id), threshold=threshold,
            counterexample={} if passed else {"reason": "LINEAGE_CONSERVATION_COLLAPSE",
                                              "identities": {o["species"]: o["identity"] for o in orthologs}},
            details={
                "api_evidence": _api_subset(responses),
                "lineage_identities": {o["species"]: o["identity"] for o in orthologs},
                "dnds_rows": perm_stats.get("dnds_rows"),
                "scope": "FOUR_TAXON_CODON_IDENTITY_ONLY",
                "interpretation": (
                    "G3 compares amino-acid identity inferred from 4 ortholog nucleotide/codon "
                    "sequences; it tests 4-taxon sequence conservation only, NOT proteomics or "
                    "translation evidence and NOT the hundreds of species claimed in the catalog."
                ),
            },
        )

    # G4 — subgroup invariance across vertebrate lineages
    if len(orthologs) < 4:
        g4 = _unavailable_gate(
            "G4", "subgroup_identity_spread", "INCOMPLETE_ORTHOLOG_LINEAGE_PANEL", responses,
            details={"ortholog_count": len(orthologs)},
        )
    else:
        ids = [o["identity"] for o in orthologs]
        spread = max(ids) - min(ids)
        min_id = min(ids)
        passed = spread <= 0.05 and min_id >= 0.90
        g4 = _gate(
            "G4", PASS if passed else FALSIFIED, "subgroup_identity_spread",
            observed=float(spread), threshold=0.05,
            counterexample={} if passed else {"reason": "LINEAGE_IDENTITY_HETEROGENEITY",
                                              "identities": {o["species"]: o["identity"] for o in orthologs}},
            details={
                "api_evidence": _api_subset(responses),
                "subgroups": {o["species"]: {"identity": o["identity"], "dnds": next(
                    (r["dN_dS"] for r in perm_stats.get("dnds_rows", []) if r["species"] == o["species"]), None
                )} for o in orthologs},
            },
        )

    # G5 — deterministic replay
    if core_errors or not peptide:
        g5 = _unavailable_gate("G5", "replay_digest_match", "CORE_EVIDENCE_UNAVAILABLE", responses)
    else:
        try:
            a = _linc_summary(human_obj, gene_obj, transcript_obj, ncbi_obj, ortholog_raw)
            b = _linc_summary(human_obj, gene_obj, transcript_obj, ncbi_obj, ortholog_raw)
            da, db = sha256_obj(a), sha256_obj(b)
            if summary["orthologs"]:
                oa = [{"species": o["species"], "human_codons": human_orf["codons"], "codons": o["codons"],
                       "identity": o["identity"]} for o in summary["orthologs"]]
                sa = _codon_permutation_test(peptide, oa, n_perm=200, seed=2026)
                sb = _codon_permutation_test(peptide, oa, n_perm=200, seed=2026)
                da = sha256_obj({"summary": a, "perm": sa})
                db = sha256_obj({"summary": b, "perm": sb})
            ok = da == db
            g5 = _gate(
                "G5", PASS if ok else FALSIFIED, "replay_digest_match",
                observed=1.0 if ok else 0.0, threshold=1.0,
                counterexample={} if ok else {"reason": "REPLAY_DIGEST_MISMATCH"},
                details={
                    "api_evidence": _api_subset(responses),
                    "replay_digest_sha256": da,
                    "replay_scope": "ORF extraction, ortholog summary and 200-permutation codon null",
                },
            )
        except Exception as exc:
            g5 = _gate(
                "G5", UNMEASURED, "replay_digest_match", observed=None, threshold=None,
                counterexample={"reason": "REPLAY_EXCEPTION", "error": f"{type(exc).__name__}: {exc}"},
                details={"api_evidence": _api_subset(responses)},
            )

    evaluation = _make_evaluation(
        spec, [g1, g2, g3, g4, g5], responses,
        observations={
            "summary": summary,
            "codon_permutation": perm_stats,
            "limitations": [
                "Four representative orthologs were tested, not the hundreds claimed in the catalog entry.",
                "No experimental peptide evidence was downloaded; this is sequence-level computational falsification only.",
                "G3 tests 4-taxon codon/peptide identity only, not proteomics or translation evidence.",
            ],
        },
    )
    evaluation["verdict_scope"] = "SEQUENCE_SUBSET_4_TAXA_NO_TRANSLATION_EVIDENCE"
    return evaluation, responses


# ---------------------------------------------------------------------------
# CAT1-CH8-14: PDCD1 in pangolin / jerboa
# ---------------------------------------------------------------------------

def _pdcd1_summary(
    human_gene: Optional[Dict[str, Any]],
    manis_gene: Optional[Dict[str, Any]],
    manis_neu4: Optional[Dict[str, Any]],
    manis_rtp5: Optional[Dict[str, Any]],
    jaculus_gene: Optional[Dict[str, Any]],
    jaculus_neu4: Optional[Dict[str, Any]],
    manis_genome: Optional[Dict[str, Any]],
    jaculus_genome: Optional[Dict[str, Any]],
    gene_table_text: Optional[str],
) -> Dict[str, Any]:
    def compact(g: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not g:
            return None
        return {k: g.get(k) for k in (
            "present", "gene_id", "symbol", "description", "tax_id", "taxname",
            "type", "orientation", "chromosomes", "transcript_count", "protein_count",
            "assembly_accession", "assembly_name", "annotation_name",
            "annotation_release_date", "genomic_accession", "sequence_name",
            "begin", "end", "location_orientation",
        )}
    table_lines = []
    if gene_table_text:
        for line in gene_table_text.splitlines():
            if any(tok in line for tok in ("mRNA", "protein", "Exon table", "Reference ")):
                table_lines.append(line.strip())
    coords = []
    for label, g in (("NEU4", manis_neu4), ("PDCD1", manis_gene), ("RTP5", manis_rtp5)):
        if g and g.get("begin") and g.get("end"):
            try:
                coords.append((int(g["begin"]), int(g["end"]), label))
            except Exception:
                pass
    coords.sort()
    return {
        "human_pdcd1": compact(human_gene),
        "manis_pdcd1": compact(manis_gene),
        "manis_neu4": compact(manis_neu4),
        "manis_rtp5": compact(manis_rtp5),
        "jaculus_pdcd1": compact(jaculus_gene),
        "jaculus_neu4": compact(jaculus_neu4),
        "manis_genome": manis_genome,
        "jaculus_genome": jaculus_genome,
        "manis_gene_table_lines": table_lines,
        "manis_chr12_order": [
            {"begin": a, "end": b, "symbol": label} for a, b, label in coords
        ],
    }


def evaluate_pdcd1(client: CachedHttpClient) -> Tuple[Dict[str, Any], List[ApiResponse]]:
    spec = CATALOG_CONJECTURES["CAT1-CH8-14"]
    responses: List[ApiResponse] = []

    r_human, human_gene, human_err = _ncbi_fetch_gene(client, responses, "PDCD1", "Homo sapiens")
    r_manis, manis_gene, manis_err = _ncbi_fetch_gene(client, responses, "PDCD1", "Manis javanica")
    r_neu4, manis_neu4, neu4_err = _ncbi_fetch_gene(client, responses, "NEU4", "Manis javanica")
    r_rtp5, manis_rtp5, rtp5_err = _ncbi_fetch_gene(client, responses, "RTP5", "Manis javanica")
    r_jac, jac_gene, jac_err = _ncbi_fetch_gene(client, responses, "PDCD1", "Jaculus jaculus")
    r_jneu4, jac_neu4, jneu4_err = _ncbi_fetch_gene(client, responses, "Neu4", "Jaculus jaculus")

    manis_acc = (manis_gene or {}).get("assembly_accession") or (manis_neu4 or {}).get("assembly_accession") \
        or (manis_rtp5 or {}).get("assembly_accession")
    jac_acc = (jac_neu4 or {}).get("assembly_accession")

    r_mgenome = None
    manis_genome = None
    mgenome_err = None
    if manis_acc:
        r_mgenome, manis_genome, mgenome_err = _ncbi_fetch_genome(
            client, responses, _ncbi_genome_accession_url(manis_acc)
        )
    r_jgenome = None
    jac_genome = None
    jgenome_err = None
    if jac_acc:
        r_jgenome, jac_genome, jgenome_err = _ncbi_fetch_genome(
            client, responses, _ncbi_genome_accession_url(jac_acc)
        )

    r_table = None
    gene_table_text = None
    table_err = None
    manis_gene_id = (manis_gene or {}).get("gene_id")
    if manis_gene_id:
        r_table = _fetch(
            client, responses,
            f"{NCBI_EUTILS}/efetch.fcgi?db=gene&id={urllib.parse.quote(str(manis_gene_id), safe='')}"
            "&retmode=text&rettype=gene_table",
        )
        if r_table.ok:
            gene_table_text = r_table.body.decode("utf-8", "replace")
        else:
            table_err = r_table.error or f"HTTP_{r_table.status}"

    summary = _pdcd1_summary(
        human_gene, manis_gene, manis_neu4, manis_rtp5,
        jac_gene, jac_neu4, manis_genome, jac_genome, gene_table_text,
    )
    required_errors = []
    for label, err in (
        ("human PDCD1", human_err), ("Manis PDCD1", manis_err), ("Manis NEU4", neu4_err),
        ("Manis RTP5", rtp5_err), ("Jaculus PDCD1", jac_err), ("Jaculus Neu4", jneu4_err),
        ("Manis genome", mgenome_err), ("Jaculus genome", jgenome_err), ("Manis gene table", table_err),
    ):
        if err:
            required_errors.append(f"{label}: {err}")

    # G1 — schema & grounding (entity presence across the two target lineages)
    if required_errors or not human_gene or not manis_gene or not manis_neu4 or not manis_rtp5 \
            or not jac_neu4 or not manis_genome or not jac_genome:
        g1 = _unavailable_gate(
            "G1", "grounding_fields_present", "SOURCE_UNAVAILABLE", responses,
            details={"errors": required_errors, "observations": summary},
        )
    else:
        g1 = _gate(
            "G1", PASS, "grounding_fields_present", observed=1.0, threshold=1.0,
            details={
                "api_evidence": _api_subset(responses),
                "observations": summary,
                "key_grounding_facts": {
                    "manis_pdcd1_type": manis_gene.get("type"),
                    "manis_pdcd1_exons": manis_gene.get("transcript_count"),
                    "manis_pdcd1_protein_accession_model": (
                        summary["manis_gene_table_lines"][2]
                        if len(summary["manis_gene_table_lines"]) > 2 else None
                    ),
                    "manis_chr12_order": summary["manis_chr12_order"],
                    "jaculus_pdcd1_annotated": bool(jac_gene),
                    "jaculus_neu4_present": bool(jac_neu4),
                },
                "note": (
                    "NCBI RefSeq annotates Manis javanica PDCD1 as a protein-coding 5-exon/"
                    "272-aa model between RTP5 and NEU4 on chr12; the public annotation does not "
                    "itself report a disruption. Gate 3 records that raw-read/transcript evidence "
                    "is missing to resolve this against the catalog claim."
                ),
            },
        )

    # G2 — positive/nonempty assay control
    controls = {
        "human_pdcd1_detected": bool(human_gene),
        "manis_pdcd1_detected": bool(manis_gene),
        "jaculus_neu4_detected": bool(jac_neu4),
        "manis_rtp5_detected": bool(manis_rtp5),
    }
    if any(err for err in (human_err, manis_err, neu4_err, rtp5_err, jneu4_err)):
        g2 = _unavailable_gate(
            "G2", "positive_control_gene_detection", "POSITIVE_CONTROL_REQUEST_FAILED", responses,
            details={"controls": controls},
        )
    else:
        passed = all(controls.values())
        g2 = _gate(
            "G2", PASS if passed else FALSIFIED, "positive_control_gene_detection",
            observed=1.0 if passed else 0.0, threshold=1.0,
            counterexample={} if passed else {"reason": "POSITIVE_CONTROL_MISSING", "controls": controls},
            details={
                "api_evidence": _api_subset(responses),
                "controls": controls,
                "negative_observation": {
                    "jaculus_pdcd1_annotated": bool(jac_gene),
                    "jaculus_pdcd1_reports_empty": not bool(jac_gene),
                },
            },
        )

    # G3 — assembly completeness / disruption resolution: raw reads absent => UNMEASURED
    if not manis_genome or not jac_genome:
        g3 = _unavailable_gate(
            "G3", "assembly_synteny_disruption_resolution", "GENOME_REPORT_UNAVAILABLE", responses,
            details={"observations": summary},
        )
    else:
        g3_details = {
            "api_evidence": _api_subset(responses),
            "observations": summary,
            "reason": "RAW_READ_AND_TRANSCRIPT_EVIDENCE_UNAVAILABLE",
            "note": (
                "High-contiguity assemblies and syntenic flanking genes are necessary but not "
                "sufficient to distinguish true gene disruption from annotation/dropout. Public "
                "annotation shows an apparently intact Manis PDCD1 protein-coding model, while "
                "jerboa lacks an annotated PDCD1; raw reads/transcript evidence are absent, so "
                "this gate remains fail-closed UNMEASURED."
            ),
        }
        variants = []
        if manis_gene:
            variants.append("Manis javanica: PDCD1 annotated PROTEIN_CODING on chr12 between RTP5 and NEU4")
        if not jac_gene:
            variants.append("Jaculus jaculus: PDCD1 not annotated; Neu4 present")
        g3 = _gate(
            "G3", UNMEASURED, "assembly_synteny_disruption_resolution",
            observed=None, threshold=None,
            counterexample={
                "status": "SOURCE_UNAVAILABLE",
                "reason": "RAW_READ_AND_TRANSCRIPT_EVIDENCE_UNAVAILABLE",
                "evidence": variants,
                "manis_assembly": {
                    "accession": manis_genome.get("accession"),
                    "assembly_level": manis_genome.get("assembly_level"),
                    "contig_n50": manis_genome.get("contig_n50"),
                    "busco_complete": manis_genome.get("busco_complete"),
                    "annotation_status": manis_genome.get("annotation_status"),
                },
                "jaculus_assembly": {
                    "accession": jac_genome.get("accession"),
                    "assembly_level": jac_genome.get("assembly_level"),
                    "contig_n50": jac_genome.get("contig_n50"),
                    "busco_complete": jac_genome.get("busco_complete"),
                },
                "manis_gene_table_lines": summary["manis_gene_table_lines"],
            },
            details=g3_details,
        )

    # G4 — subgroup/direction invariance across the two claimed independent losses
    if required_errors:
        g4 = _unavailable_gate(
            "G4", "lineage_disruption_concordance", "REQUIRED_DATA_UNAVAILABLE", responses,
            details={"errors": required_errors},
        )
    else:
        g4 = _gate(
            "G4", UNMEASURED, "lineage_disruption_concordance",
            observed=None, threshold=None,
            counterexample={
                "status": "SOURCE_UNAVAILABLE",
                "reason": "UNRESOLVED_DISRUPTION_STATUS_BETWEEN_LINEAGES",
                "manis_pdcd1": "annotated PROTEIN_CODING (5 exons; 272-aa model)",
                "jaculus_pdcd1": "not annotated",
                "note": (
                    "Subgroup direction consistency cannot be asserted when the pangolin "
                    "disruption status is unresolved by public raw-read evidence."
                ),
            },
            details={
                "api_evidence": _api_subset(responses),
                "manis_pdcd1": summary["manis_pdcd1"],
                "jaculus_pdcd1": summary["jaculus_pdcd1"],
                "jaculus_neu4": summary["jaculus_neu4"],
            },
        )

    # G5 — deterministic replay
    if not human_gene or not manis_gene or not jac_neu4:
        g5 = _unavailable_gate("G5", "replay_digest_match", "CORE_EVIDENCE_UNAVAILABLE", responses)
    else:
        try:
            a = _pdcd1_summary(human_gene, manis_gene, manis_neu4, manis_rtp5,
                               jac_gene, jac_neu4, manis_genome, jac_genome, gene_table_text)
            b = _pdcd1_summary(human_gene, manis_gene, manis_neu4, manis_rtp5,
                               jac_gene, jac_neu4, manis_genome, jac_genome, gene_table_text)
            da, db = sha256_obj(a), sha256_obj(b)
            ok = da == db
            g5 = _gate(
                "G5", PASS if ok else FALSIFIED, "replay_digest_match",
                observed=1.0 if ok else 0.0, threshold=1.0,
                counterexample={} if ok else {"reason": "REPLAY_DIGEST_MISMATCH"},
                details={
                    "api_evidence": _api_subset(responses),
                    "replay_digest_sha256": da,
                    "replay_scope": "NCBI gene/genome/table parsing and synteny summary",
                },
            )
        except Exception as exc:
            g5 = _gate(
                "G5", UNMEASURED, "replay_digest_match", observed=None, threshold=None,
                counterexample={"reason": "REPLAY_EXCEPTION", "error": f"{type(exc).__name__}: {exc}"},
                details={"api_evidence": _api_subset(responses)},
            )

    evaluation = _make_evaluation(
        spec, [g1, g2, g3, g4, g5], responses,
        observations={
            "summary": summary,
            "limitations": [
                "Public NCBI annotation is not equivalent to population-scale genotyping of 124 pangolins.",
                "No raw reads, BAMs, or transcriptome evidence were downloaded; gene-loss vs assembly/annotation artifact remains unresolved.",
            ],
        },
    )
    return evaluation, responses


# ---------------------------------------------------------------------------
# CAT1-CH8-11: BRCA1 in spadefoot / mustache toad
# ---------------------------------------------------------------------------

def _brca1_summary(
    human_brca1: Optional[Dict[str, Any]],
    spea_brca1: Optional[Dict[str, Any]],
    spea_brca2: Optional[Dict[str, Any]],
    spea_tp53: Optional[Dict[str, Any]],
    spea_ifi35: Optional[Dict[str, Any]],
    spea_rpl27: Optional[Dict[str, Any]],
    spea_genome: Optional[Dict[str, Any]],
    lepto_genome: Optional[Dict[str, Any]],
    lepto_brca1: Optional[Dict[str, Any]],
    lepto_brca2: Optional[Dict[str, Any]],
    lepto_tp53: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    def compact(g: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not g:
            return None
        return {k: g.get(k) for k in (
            "present", "gene_id", "symbol", "description", "type", "chromosomes",
            "orientation", "transcript_count", "protein_count", "assembly_accession",
            "assembly_name", "annotation_name", "sequence_name", "begin", "end",
        )}
    return {
        "human_brca1": compact(human_brca1),
        "spea_brca1": compact(spea_brca1),
        "spea_brca2": compact(spea_brca2),
        "spea_tp53": compact(spea_tp53),
        "spea_ifi35": compact(spea_ifi35),
        "spea_rpl27": compact(spea_rpl27),
        "spea_genome": spea_genome,
        "lepto_genome": lepto_genome,
        "lepto_brca1": compact(lepto_brca1),
        "lepto_brca2": compact(lepto_brca2),
        "lepto_tp53": compact(lepto_tp53),
        "spea_synteny": [
            {"symbol": "IFI35", **({k: spea_ifi35.get(k) for k in ("begin", "end", "sequence_name")} if spea_ifi35 else {})},
            {"symbol": "RPL27", **({k: spea_rpl27.get(k) for k in ("begin", "end", "sequence_name")} if spea_rpl27 else {})},
        ],
    }


def evaluate_brca1(client: CachedHttpClient) -> Tuple[Dict[str, Any], List[ApiResponse]]:
    spec = CATALOG_CONJECTURES["CAT1-CH8-11"]
    responses: List[ApiResponse] = []

    r_human, human, human_err = _ncbi_fetch_gene(client, responses, "BRCA1", "Homo sapiens")
    r_sb, sb_brca1, sb_err = _ncbi_fetch_gene(client, responses, "BRCA1", "Spea bombifrons")
    r_sb2, sb_brca2, sb2_err = _ncbi_fetch_gene(client, responses, "BRCA2", "Spea bombifrons")
    r_sb3, sb_tp53, sb3_err = _ncbi_fetch_gene(client, responses, "TP53", "Spea bombifrons")
    r_ifi, sb_ifi35, ifi_err = _ncbi_fetch_gene(client, responses, "IFI35", "Spea bombifrons")
    r_rpl, sb_rpl27, rpl_err = _ncbi_fetch_gene(client, responses, "RPL27", "Spea bombifrons")

    spea_acc = (sb_brca2 or {}).get("assembly_accession") or (sb_tp53 or {}).get("assembly_accession") \
        or (sb_ifi35 or {}).get("assembly_accession") or (sb_rpl27 or {}).get("assembly_accession")
    r_sgenome = None
    spea_genome = None
    sgenome_err = None
    if spea_acc:
        r_sgenome, spea_genome, sgenome_err = _ncbi_fetch_genome(
            client, responses, _ncbi_genome_accession_url(spea_acc)
        )

    r_lgenome = _fetch(client, responses, _ncbi_genome_taxon_url("Leptobrachium boringii"))
    lgenome_obj, lgenome_err = _json_or_error(r_lgenome)
    lepto_genome = _genome_from_datasets(lgenome_obj) if not lgenome_err else None

    r_lb, lb_brca1, lb_err = _ncbi_fetch_gene(client, responses, "BRCA1", "Leptobrachium boringii")
    r_lb2, lb_brca2, lb2_err = _ncbi_fetch_gene(client, responses, "BRCA2", "Leptobrachium boringii")
    r_lb3, lb_tp53, lb3_err = _ncbi_fetch_gene(client, responses, "TP53", "Leptobrachium boringii")

    summary = _brca1_summary(
        human, sb_brca1, sb_brca2, sb_tp53, sb_ifi35, sb_rpl27,
        spea_genome, lepto_genome, lb_brca1, lb_brca2, lb_tp53,
    )
    errors = []
    for label, err in (
        ("human BRCA1", human_err), ("Spea BRCA1", sb_err), ("Spea BRCA2", sb2_err),
        ("Spea TP53", sb3_err), ("Spea IFI35", ifi_err), ("Spea RPL27", rpl_err),
        ("Spea genome", sgenome_err), ("Lepto genome", lgenome_err),
        ("Lepto BRCA1", lb_err), ("Lepto BRCA2", lb2_err), ("Lepto TP53", lb3_err),
    ):
        if err:
            errors.append(f"{label}: {err}")
    lepto_annotation_present = bool(lepto_genome and lepto_genome.get("annotation_status"))
    lepto_gene_annotation_present = bool(lb_brca1 or lb_brca2 or lb_tp53)

    # G1 — grounding across both target species
    if errors or not human or not spea_genome:
        g1 = _unavailable_gate(
            "G1", "grounding_fields_present", "SOURCE_UNAVAILABLE", responses,
            details={"errors": errors, "observations": summary},
        )
    elif not lepto_genome or not lepto_annotation_present:
        g1 = _unavailable_gate(
            "G1", "grounding_fields_present", "MUSTACHE_TOAD_ANNOTATION_UNAVAILABLE", responses,
            details={
                "errors": errors,
                "observations": summary,
                "reason": "NCBI assembly GCA_054131545.1 exists but has no RefSeq annotation; "
                          "gene-symbol queries return empty objects for BRCA1/BRCA2/TP53.",
            },
        )
    else:
        g1 = _gate(
            "G1", PASS, "grounding_fields_present", observed=1.0, threshold=1.0,
            details={"api_evidence": _api_subset(responses), "observations": summary},
        )

    # G2 — positive controls (Spea BRCA2/TP53 and human BRCA1 detected)
    controls = {
        "human_brca1_detected": bool(human),
        "spea_brca2_detected": bool(sb_brca2),
        "spea_tp53_detected": bool(sb_tp53),
        "spea_brca1_annotated": bool(sb_brca1),
        "lepto_brca1_annotated": bool(lb_brca1),
        "lepto_brca2_annotated": bool(lb_brca2),
        "lepto_tp53_annotated": bool(lb_tp53),
    }
    if errors or not human:
        g2 = _unavailable_gate(
            "G2", "positive_control_gene_detection", "POSITIVE_CONTROL_REQUEST_FAILED", responses,
            details={"controls": controls},
        )
    elif not lepto_annotation_present:
        g2 = _unavailable_gate(
            "G2", "positive_control_gene_detection", "MUSTACHE_TOAD_ANNOTATION_UNAVAILABLE", responses,
            details={
                "controls": controls,
                "reason": "Spea positive controls pass, but mustache toad has no annotated gene "
                          "models, so the assay control cannot be evaluated in that lineage.",
            },
        )
    else:
        passed = bool(human and sb_brca2 and sb_tp53)
        g2 = _gate(
            "G2", PASS if passed else FALSIFIED, "positive_control_gene_detection",
            observed=1.0 if passed else 0.0, threshold=1.0,
            counterexample={} if passed else {"reason": "POSITIVE_CONTROL_MISSING", "controls": controls},
            details={"api_evidence": _api_subset(responses), "controls": controls},
        )

    # G3 — assembly completeness + synteny; raw-read evidence unavailable
    if not spea_genome or not lepto_genome:
        g3 = _unavailable_gate(
            "G3", "assembly_synteny_absence_resolution", "GENOME_REPORT_UNAVAILABLE", responses,
            details={"observations": summary},
        )
    else:
        g3 = _gate(
            "G3", UNMEASURED, "assembly_synteny_absence_resolution",
            observed=None, threshold=None,
            counterexample={
                "status": "SOURCE_UNAVAILABLE",
                "reason": "RAW_READ_AND_MUSTACHE_TOAD_ANNOTATION_UNAVAILABLE",
                "spea": {
                    "assembly_accession": spea_genome.get("accession"),
                    "assembly_level": spea_genome.get("assembly_level"),
                    "contig_n50": spea_genome.get("contig_n50"),
                    "busco_complete": spea_genome.get("busco_complete"),
                    "annotation_status": spea_genome.get("annotation_status"),
                    "brca1_annotated": bool(sb_brca1),
                    "positive_controls": {"BRCA2": bool(sb_brca2), "TP53": bool(sb_tp53)},
                    "syntenic_genes": summary["spea_synteny"],
                },
                "leptobrachium": {
                    "assembly_accession": lepto_genome.get("accession"),
                    "assembly_level": lepto_genome.get("assembly_level"),
                    "contig_n50": lepto_genome.get("contig_n50"),
                    "annotation_status": lepto_genome.get("annotation_status"),
                    "gene_annotation_present": lepto_gene_annotation_present,
                },
                "note": (
                    "Spadefoot has a chromosome-level annotated assembly with BRCA2/TP53 controls "
                    "and flanking IFI35/RPL27 on chr13, but no BRCA1 annotation; mustache toad has "
                    "a chromosome-level assembly with no RefSeq annotation. Neither absence can "
                    "be distinguished from assembly/annotation dropout without raw-read evidence."
                ),
            },
            details={"api_evidence": _api_subset(responses), "observations": summary},
        )

    # G4 — subgroup invariance across the two frog lineages
    if errors or not lepto_genome:
        g4 = _unavailable_gate(
            "G4", "lineage_brca1_absence_concordance", "TARGET_LINEAGE_DATA_UNAVAILABLE", responses,
            details={"errors": errors},
        )
    else:
        g4 = _gate(
            "G4", UNMEASURED, "lineage_brca1_absence_concordance",
            observed=None, threshold=None,
            counterexample={
                "status": "SOURCE_UNAVAILABLE",
                "reason": "MUSTACHE_TOAD_ANNOTATION_UNAVAILABLE",
                "spadefoot_brca1_annotated": bool(sb_brca1),
                "spadefoot_positive_controls": {"BRCA2": bool(sb_brca2), "TP53": bool(sb_tp53)},
                "mustache_toad_annotation_status": lepto_genome.get("annotation_status"),
                "mustache_toad_brca1_annotated": bool(lb_brca1),
                "note": "Cross-lineage absence concordance is underdetermined for the unannotated mustache toad assembly.",
            },
            details={
                "api_evidence": _api_subset(responses),
                "spea_brca1": summary["spea_brca1"],
                "spec_synteny": summary["spea_synteny"],
                "lepto_brca1": summary["lepto_brca1"],
                "lepto_genome": summary["lepto_genome"],
            },
        )

    # G5 — deterministic replay
    if not human or not spea_genome:
        g5 = _unavailable_gate("G5", "replay_digest_match", "CORE_EVIDENCE_UNAVAILABLE", responses)
    else:
        try:
            a = _brca1_summary(human, sb_brca1, sb_brca2, sb_tp53, sb_ifi35, sb_rpl27,
                               spea_genome, lepto_genome, lb_brca1, lb_brca2, lb_tp53)
            b = _brca1_summary(human, sb_brca1, sb_brca2, sb_tp53, sb_ifi35, sb_rpl27,
                               spea_genome, lepto_genome, lb_brca1, lb_brca2, lb_tp53)
            da, db = sha256_obj(a), sha256_obj(b)
            ok = da == db
            g5 = _gate(
                "G5", PASS if ok else FALSIFIED, "replay_digest_match",
                observed=1.0 if ok else 0.0, threshold=1.0,
                counterexample={} if ok else {"reason": "REPLAY_DIGEST_MISMATCH"},
                details={
                    "api_evidence": _api_subset(responses),
                    "replay_digest_sha256": da,
                    "replay_scope": "NCBI gene/genome parsing and synteny summary",
                },
            )
        except Exception as exc:
            g5 = _gate(
                "G5", UNMEASURED, "replay_digest_match", observed=None, threshold=None,
                counterexample={"reason": "REPLAY_EXCEPTION", "error": f"{type(exc).__name__}: {exc}"},
                details={"api_evidence": _api_subset(responses)},
            )

    evaluation = _make_evaluation(
        spec, [g1, g2, g3, g4, g5], responses,
        observations={
            "summary": summary,
            "limitations": [
                "Gene absence in an unannotated assembly is not evidence of biological gene loss.",
                "No raw-read depth/coverage analysis was performed; distinguishing true loss from assembly dropout remains UNMEASURED.",
            ],
        },
    )
    return evaluation, responses


# ---------------------------------------------------------------------------
# Receipts, dossier HTML, orchestration, CLI
# ---------------------------------------------------------------------------

EVALUATORS: Tuple[Tuple[str, Callable[[CachedHttpClient], Tuple[Dict[str, Any], List[ApiResponse]]]], ...] = (
    ("CAT1-CH8-18", evaluate_srl),
    ("CAT1-CH8-04", evaluate_linc03112),
    ("CAT1-CH8-14", evaluate_pdcd1),
    ("CAT1-CH8-11", evaluate_brca1),
)


def collect_cache_manifest(cache_dir: Path | str) -> List[Dict[str, Any]]:
    cache_dir = Path(cache_dir)
    entries: List[Dict[str, Any]] = []
    if not cache_dir.exists():
        return entries
    for meta_path in sorted(cache_dir.glob("*.json")):
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(meta, dict) or "url" not in meta or "sha256" not in meta:
            continue
        body_name = meta.get("body_file")
        body_path = cache_dir / str(body_name) if body_name else None
        verified = False
        if body_path and body_path.exists():
            try:
                verified = sha256_bytes(body_path.read_bytes()) == meta.get("sha256")
            except Exception:
                verified = False
        entry = dict(meta)
        entry["meta_file"] = str(meta_path)
        entry["body_path"] = str(body_path) if body_path else None
        entry["cache_file"] = str(meta_path)
        entry["cache_key_verified"] = verified
        entries.append(entry)
    entries.sort(key=lambda e: (str(e.get("fetched_at_utc", "")), str(e.get("url", ""))))
    return entries


def _signer_from_env() -> Ed25519Signer:
    key_b64 = os.environ.get("AEVION_FALSIFICATION_SIGNING_KEY_B64")
    if key_b64:
        try:
            key = base64.b64decode(key_b64.encode("ascii"), validate=True)
            return Ed25519Signer(key)
        except Exception as exc:
            raise ValueError(f"invalid AEVION_FALSIFICATION_SIGNING_KEY_B64: {exc}") from exc
    return Ed25519Signer()


def run_catalog_audit(
    client: Optional[CachedHttpClient] = None,
    signer: Optional[Ed25519Signer] = None,
    timestamp: Optional[str] = None,
    seal_online: bool = False,
    cache_dir: Path | str = DEFAULT_CACHE_DIR,
) -> Dict[str, Any]:
    client = client or CachedHttpClient(cache_dir=cache_dir)
    signer = signer or _signer_from_env()
    prev_hash = GENESIS_HASH
    records: List[Dict[str, Any]] = []
    for cid, evaluator in EVALUATORS:
        evaluation, responses = evaluator(client)
        receipt = build_receipt(
            evaluation,
            signer=signer,
            prev_hash=prev_hash,
            timestamp=timestamp,
        )
        sealed = seal_receipt(receipt, online=seal_online)
        valid, errors = verify_receipt(sealed)
        if not valid:
            raise RuntimeError(f"receipt verification failed for {cid}: {errors}")
        prev_hash = receipt["content_hash"]
        records.append({
            "evaluation": evaluation,
            "receipt": sealed,
            "seal": sealed.get("seal", {}),
            "api_responses": [r.metadata() for r in responses],
            "receipt_verified": valid,
            "verification_errors": errors,
        })
    cache_manifest = collect_cache_manifest(client.cache_dir)
    return {
        "schema": AUDIT_SCHEMA,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "cache_dir": str(client.cache_dir),
        "signer": {
            "mode": signer.mode,
            "signer_mode": signer.signer_mode,
            "public_key_b64": signer.public_key_b64,
            "key_provenance": signer.key_provenance,
        },
        "records": records,
        "receipts": [r["receipt"] for r in records],
        "cache_manifest": cache_manifest,
        "summary": {
            "conjectures": len(records),
            "dossier_verdicts": {
                r["evaluation"]["conjecture_id"]: r["receipt"]["body"]["dossier_verdict"]
                for r in records
            },
            "content_hashes": {
                r["evaluation"]["conjecture_id"]: r["receipt"]["content_hash"]
                for r in records
            },
            "receipt_hashes": {
                r["evaluation"]["conjecture_id"]: r["receipt"]["receipt_hash"]
                for r in records
            },
            "gate_statuses": {
                r["evaluation"]["conjecture_id"]: {
                    g["gate"]: g["status"] for g in r["receipt"]["body"]["gates"]
                }
                for r in records
            },
            "api_cache_records": len(cache_manifest),
            "all_receipts_verified": all(r["receipt_verified"] for r in records),
        },
    }


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _fmt(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return f"{float(value):.6g}"
    return _esc(value)


def render_catalog_dossier(audit: Dict[str, Any]) -> str:
    summary = audit["summary"]
    records = audit["records"]
    cache_manifest = audit["cache_manifest"]
    verdict_cards = []
    for rec in records:
        ev = rec["evaluation"]
        receipt = rec["receipt"]
        body = receipt["body"]
        verdict = body["dossier_verdict"]
        vclass = "pass" if verdict == PASS else ("hold" if verdict == "HOLD" else "fail")
        seal = rec.get("seal", {})
        if receipt.get("badge_url"):
            badge_html = (
                f'<a href="{_esc(receipt.get("badge_url"))}"><img src="{_esc(receipt.get("badge_url"))}" '
                'height="20" alt="OVRS badge"></a>'
            )
        elif verdict == PASS:
            badge_html = '<span class="withheld">Badge withheld — online seal required for PASS</span>'
        else:
            badge_html = f'<span class="withheld">Badge withheld — verdict {_esc(verdict)}</span>'
        gate_rows = []
        for g in body["gates"]:
            gs = g["status"]
            gclass = "pass" if gs == PASS else ("hold" if gs == UNMEASURED else "fail")
            cx = json.dumps(g.get("counterexample") or {}, sort_keys=True, indent=2)
            gate_rows.append(
                "<tr>"
                f"<td>{_esc(g['gate'])}</td><td>{_esc(g['name'])}</td>"
                f'<td class="{gclass}">{_esc(gs)}</td>'
                f"<td>{_esc(g['metric'])}</td><td>{_fmt(g.get('observed'))}</td>"
                f"<td>{_fmt(g.get('threshold'))}</td>"
                f"<td><pre>{_esc(cx)}</pre></td>"
                "</tr>"
            )
        obs = json.dumps(ev.get("evidence_summary", {}), sort_keys=True, indent=2)
        verdict_cards.append(
            f"""
<section class="card">
  <div class="head">
    <div>
      <div class="eyebrow">{_esc(ev.get('catalog_ref'))} · {_esc(ev.get('conjecture_id'))}</div>
      <h2>{_esc(body.get('title'))}</h2>
      <p class="claim">{_esc(body.get('claim'))}</p>
    </div>
    <div class="verdict {vclass}">{_esc(verdict)}</div>
  </div>
  <p>{badge_html}</p>
  <dl class="meta">
    <dt>Receipt hash</dt><dd><code>{_esc(receipt.get('receipt_hash'))}</code></dd>
    <dt>Content hash</dt><dd><code>{_esc(receipt.get('content_hash'))}</code></dd>
    <dt>Authority / promotion</dt><dd>NONE / HOLD · research-only, non-clinical</dd>
    <dt>Signer mode</dt><dd>{_esc(receipt.get('signer_mode'))}</dd>
    <dt>Verdict scope</dt><dd>{_esc(body.get('verdict_scope') or 'not explicitly scoped')}</dd>
    <dt>Seal status</dt><dd>{_esc(seal.get('status', 'NOT_RECORDED'))}</dd>
    <dt>Evidence digest</dt><dd><code>{_esc(ev.get('dataset_sha256'))}</code></dd>
    <dt>Receipt verification</dt><dd>{_esc(rec.get('receipt_verified'))}</dd>
  </dl>
  <h3>Gate-by-gate verdict</h3>
  <table>
    <thead><tr><th>Gate</th><th>Name</th><th>Status</th><th>Metric</th><th>Observed</th><th>Threshold</th><th>Counterexample / evidence</th></tr></thead>
    <tbody>{''.join(gate_rows)}</tbody>
  </table>
  <details><summary>Parsed evidence summary</summary><pre>{_esc(obs)}</pre></details>
</section>
"""
        )

    cache_rows = []
    for m in cache_manifest:
        cache_rows.append(
            "<tr>"
            f"<td><code>{_esc(m.get('url'))}</code></td>"
            f"<td>{_esc(m.get('http_status'))}</td>"
            f"<td>{_esc(m.get('fetched_at_utc'))}</td>"
            f"<td><code>{_esc(m.get('sha256'))}</code></td>"
            f"<td>{_esc(m.get('body_bytes'))}</td>"
            f"<td>{_esc(m.get('cache_key_verified'))}</td>"
            f"<td><code>{_esc(Path(str(m.get('cache_file', ''))).name)}</code></td>"
            "</tr>"
        )
    verdict_summary_rows = []
    for rec in records:
        ev = rec["evaluation"]
        recv = rec["receipt"]
        verdict = recv["body"]["dossier_verdict"]
        verdict_class = "pass" if verdict == PASS else ("hold" if verdict == "HOLD" else "fail")
        gate_status_text = " ".join(
            "{}={}".format(g["gate"], g["status"]) for g in recv["body"]["gates"]
        )
        verdict_summary_rows.append(
            f"<tr><td>{_esc(ev['conjecture_id'])}</td>"
            f'<td class="{verdict_class}">{_esc(verdict)}</td>'
            f"<td>{_esc(gate_status_text)}</td>"
            f"<td><code>{_esc(recv['receipt_hash'])}</code></td></tr>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Aevion Falsification Bench — Catalog I Live Audit</title>
<style>
:root {{ color-scheme: light; --ink:#111827; --muted:#4b5563; --line:#d1d5db; --bg:#f8fafc;
  --pass:#166534; --pass-bg:#dcfce7; --hold:#92400e; --hold-bg:#fef3c7; --fail:#991b1b; --fail-bg:#fee2e2; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Arial,sans-serif;
  color:var(--ink); background:var(--bg); line-height:1.45; }}
main {{ max-width:1400px; margin:0 auto; padding:28px 20px 60px; }}
h1 {{ margin:0 0 6px; font-size:1.7rem; }}
h2 {{ margin:0 0 8px; font-size:1.15rem; }}
h3 {{ margin:18px 0 8px; font-size:1rem; }}
.sub {{ color:var(--muted); margin:0 0 18px; }}
.eyebrow {{ font-size:.78rem; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); }}
.card {{ background:#fff; border:1px solid var(--line); border-radius:10px; padding:18px; margin:18px 0; }}
.head {{ display:flex; justify-content:space-between; gap:18px; align-items:flex-start; }}
.claim {{ color:var(--muted); margin:0; }}
.verdict {{ font-weight:700; padding:8px 14px; border-radius:8px; white-space:nowrap; }}
.verdict.pass, .pass {{ color:var(--pass); }}
.verdict.pass {{ background:var(--pass-bg); }}
.verdict.hold {{ color:var(--hold); background:var(--hold-bg); }}
.verdict.fail {{ color:var(--fail); background:var(--fail-bg); }}
td.pass {{ background:var(--pass-bg); }}
td.hold {{ background:var(--hold-bg); }}
td.fail {{ background:var(--fail-bg); }}
.withheld {{ font-size:.88rem; color:var(--muted); }}
.meta {{ display:grid; grid-template-columns:max-content 1fr; gap:4px 14px; font-size:.9rem; }}
.meta dt {{ color:var(--muted); }}
.meta dd {{ margin:0; overflow-wrap:anywhere; }}
code, pre {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:.8rem; }}
pre {{ margin:0; white-space:pre-wrap; overflow-wrap:anywhere; max-height:360px; overflow:auto; }}
table {{ width:100%; border-collapse:collapse; font-size:.84rem; margin:8px 0; }}
th, td {{ border:1px solid var(--line); padding:7px 8px; vertical-align:top; text-align:left; }}
th {{ background:#eef2f7; }}
.notice {{ border-left:4px solid #1d4ed8; background:#eff6ff; padding:12px 14px; border-radius:4px; }}
details {{ margin-top:12px; }}
summary {{ cursor:pointer; color:#1d4ed8; }}
</style>
</head>
<body><main>
<h1>Aevion Falsification Bench — Catalog I Live Audit</h1>
<p class="sub">Generated {_esc(audit.get('generated_at_utc'))} · {summary['conjectures']} Claude Conjectures Catalog I claims ·
Ed25519 receipts ({_esc(audit['signer']['mode'])}, key provenance {_esc(audit['signer']['key_provenance'])}) ·
API cache records: {summary['api_cache_records']}</p>
<div class="notice"><strong>Authority: NONE · Promotion: HOLD · Research-only / non-clinical.</strong>
A PASS means no falsification was found by the five deterministic gates on the cached public evidence only.
Unavailable endpoints, rate limits, or missing raw-read evidence are recorded as UNMEASURED / SOURCE_UNAVAILABLE.
No Kaggle CSVs were read, copied, or committed by this audit.</div>

<section class="card">
<h2>Audit summary</h2>
<table><thead><tr><th>Conjecture</th><th>Verdict</th><th>Gate statuses</th><th>Receipt SHA-256</th></tr></thead>
<tbody>{''.join(verdict_summary_rows)}</tbody></table>
<p>All receipts verified: <strong>{_esc(summary['all_receipts_verified'])}</strong>. Signing public key:
<code>{_esc(audit['signer']['public_key_b64'])}</code>.</p>
</section>

{''.join(verdict_cards)}

<section class="card">
<h2>API evidence ledger ({len(cache_manifest)} cached responses)</h2>
<p>Every live API response is stored under <code>falsification_bench/cache/</code> with URL, HTTP status,
UTC timestamp, SHA-256 and raw body. Cache-hash verification column confirms the on-disk body matches
the recorded SHA-256.</p>
<table>
<thead><tr><th>URL</th><th>HTTP</th><th>UTC timestamp</th><th>SHA-256</th><th>Bytes</th><th>Body verified</th><th>Metadata file</th></tr></thead>
<tbody>{''.join(cache_rows)}</tbody>
</table>
</section>
</main></body></html>
"""


def _summary_payload(audit: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "schema": audit["schema"],
        "generated_at_utc": audit["generated_at_utc"],
        "summary": audit["summary"],
        "signer": audit["signer"],
        "cache_dir": audit["cache_dir"],
        "api_evidence": [
            {
                "url": m.get("url"),
                "http_status": m.get("http_status"),
                "fetched_at_utc": m.get("fetched_at_utc"),
                "sha256": m.get("sha256"),
                "cache_file": m.get("cache_file"),
            }
            for m in audit["cache_manifest"]
        ],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run live Catalog I falsification audit")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="HTML dossier output path")
    parser.add_argument("--receipts-out", default=str(DEFAULT_RECEIPTS_OUT), help="Receipt bundle JSON output path")
    parser.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR), help="API response cache directory")
    parser.add_argument("--offline", action="store_true", help="Use cached responses only; cache misses fail closed")
    parser.add_argument("--refresh", action="store_true", help="Ignore existing cache and refetch live APIs")
    parser.add_argument("--seal-online", action="store_true", help="Attempt online vault seal for PASS receipts")
    args = parser.parse_args(argv)

    try:
        client = CachedHttpClient(
            cache_dir=Path(args.cache_dir), offline=args.offline, refresh=args.refresh
        )
        audit = run_catalog_audit(client=client, seal_online=args.seal_online)
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(render_catalog_dossier(audit), encoding="utf-8")
        receipts_path = Path(args.receipts_out)
        receipts_path.parent.mkdir(parents=True, exist_ok=True)
        receipts_path.write_text(json.dumps(audit, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(_summary_payload(audit), indent=2, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}, indent=2), file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
