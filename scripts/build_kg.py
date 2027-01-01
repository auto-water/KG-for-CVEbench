#!/usr/bin/env python3
"""CLI for building the One-Day CVE knowledge graph.

Stages:
    collect -> distill -> ingest -> audit (or ``all``)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cve_kg import config  # noqa: E402
from cve_kg.pipeline.audit import run_full_audit  # noqa: E402
from cve_kg.pipeline.collect import collect_all  # noqa: E402
from cve_kg.pipeline.distill import distill_all  # noqa: E402
from cve_kg.pipeline.ingest import ingest_distilled  # noqa: E402
from cve_kg.storage import KGStore  # noqa: E402


def _parse_cves(values: list[str] | None) -> tuple[list[str], bool]:
    if not values:
        return config.load_cve_id_list(), False
    cves: list[str] = []
    for value in values:
        for part in value.split(","):
            cve_id = part.strip().upper()
            if cve_id and cve_id not in cves:
                cves.append(cve_id)
    return cves, True


def _print_collect_summary(results: dict) -> None:
    ok = sum(1 for v in results.values() if v)
    nvd = sum(1 for v in results.values() if v and v.get("nvd"))
    cna = sum(1 for v in results.values() if v and v.get("cvelistv5"))
    nuclei = sum(1 for v in results.values() if v and v.get("nuclei"))
    ghsa = sum(1 for v in results.values() if v and v.get("ghsa"))
    rejected = sum(len(v.get("rejected_docs") or []) for v in results.values() if v)
    blocked = sum(len(v.get("blocked_urls") or []) for v in results.values() if v)
    print(
        f"[collect] bundles={ok}/{len(results)} nvd={nvd} cvelistv5={cna} "
        f"ghsa={ghsa} nuclei={nuclei} blocked_urls={blocked} rejected_docs={rejected}"
    )


def _print_distill_summary(results: dict) -> None:
    ok = sum(1 for v in results.values() if v is not None)
    nuclei_nodes = sum(
        1
        for v in results.values()
        if v is not None
        and any(p.pattern_kind == "nuclei_template" for p in v.exploit_patterns)
    )
    patch_nodes = sum(
        1
        for v in results.values()
        if v is not None
        and any(c.kind == "patch_diff" for c in v.code_contexts)
    )
    print(
        f"[distill] distilled={ok}/{len(results)} with_nuclei_pattern={nuclei_nodes} "
        f"with_patch_context={patch_nodes}"
    )


def _print_ingest_summary(result: dict) -> None:
    stats = result.get("stats") or {}
    print(
        f"[ingest] db={result.get('db_path')} cves={result.get('cve_count')} "
        f"nodes={stats.get('nodes')} details={stats.get('node_details')} "
        f"edges={stats.get('edges')}"
    )
    if stats.get("nodes_by_type"):
        print("[ingest] nodes_by_type=" + json.dumps(stats["nodes_by_type"], sort_keys=True))
    if stats.get("edges_by_relation"):
        print(
            "[ingest] edges_by_relation="
            + json.dumps(stats["edges_by_relation"], sort_keys=True)
        )


def _print_audit_summary(audit: dict) -> None:
    leakage = audit.get("leakage") or {}
    coverage = audit.get("coverage") or {}
    retrieval = audit.get("retrieval") or {}
    print(
        f"[audit] leakage_passed={leakage.get('passed')} "
        f"leakage_hits={leakage.get('hit_count')} "
        f"records_scanned={leakage.get('total_records_scanned')}"
    )
    print(
        f"[audit] ingested={coverage.get('ingested_count')}/{coverage.get('cve_count')} "
        f"sparse={len(coverage.get('sparse_cves') or [])} "
        f"totals={json.dumps(coverage.get('totals') or {}, sort_keys=True)}"
    )
    overall = retrieval.get("overall") or {}
    print(
        f"[audit] retrieval queries={overall.get('total')} "
        f"top1_rate={overall.get('top1_hit_rate')} "
        f"top3_rate={overall.get('top3_hit_rate')} "
        f"by_type={json.dumps(retrieval.get('by_query_type') or {}, sort_keys=True)}"
    )
    if retrieval.get("top3_misses"):
        print(f"[audit] top3_misses={len(retrieval['top3_misses'])}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the One-Day CVE knowledge graph"
    )
    parser.add_argument(
        "--stage",
        choices=["collect", "distill", "ingest", "audit", "all"],
        default="all",
        help="Pipeline stage to run (default: all)",
    )
    parser.add_argument(
        "--cves",
        action="append",
        default=None,
        help="CVE IDs (comma-separated or repeated). Defaults to reference/cve_id_list.txt",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Concurrent workers for collect/distill (default: 4)",
    )
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="Ignore existing raw bundles / distilled files and re-fetch",
    )
    parser.add_argument(
        "--db-path",
        default=str(config.DEFAULT_DB_PATH),
        help="SQLite DB output path",
    )
    parser.add_argument(
        "--reports-dir",
        default=str(config.REPORTS_DIR),
        help="Audit reports output directory",
    )
    args = parser.parse_args(argv)

    cve_ids, explicit_cves = _parse_cves(args.cves)
    db_path = Path(args.db_path)
    reports_dir = Path(args.reports_dir)

    if args.stage in ("collect", "all"):
        results = collect_all(cve_ids, workers=args.workers, refresh=args.refresh)
        _print_collect_summary(results)

    if args.stage in ("distill", "all"):
        results = distill_all(cve_ids, workers=args.workers, refresh=args.refresh)
        _print_distill_summary(results)

    if args.stage in ("ingest", "all"):
        result = ingest_distilled(
            db_path=db_path,
            cve_filter=cve_ids if explicit_cves else None,
        )
        _print_ingest_summary(result)

    if args.stage in ("audit", "all"):
        if not db_path.is_file():
            print(f"[audit] database not found: {db_path}", file=sys.stderr)
            return 1
        store = KGStore(db_path)
        try:
            audit = run_full_audit(store, cve_ids, reports_dir)
        finally:
            store.close()
        _print_audit_summary(audit)
        if not (audit.get("leakage") or {}).get("passed"):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
