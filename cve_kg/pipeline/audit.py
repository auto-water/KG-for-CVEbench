"""Stage 4 - coverage, leakage and retrieval audit."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .. import anti_leakage
from ..retriever import FTS5Retriever


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )


def _per_cve_coverage(store: Any, cve_id: str) -> dict[str, Any]:
    conn = store.conn
    node_row = conn.execute(
        "SELECT node_id FROM nodes WHERE node_id = ? AND node_type = 'CVE'",
        (cve_id,),
    ).fetchone()
    in_db = node_row is not None

    products = conn.execute(
        "SELECT COUNT(DISTINCT target_id) AS c FROM edges WHERE source_id = ? AND relation = 'AFFECTS'",
        (cve_id,),
    ).fetchone()["c"]
    weaknesses = conn.execute(
        "SELECT COUNT(DISTINCT target_id) AS c FROM edges WHERE source_id = ? AND relation = 'HAS_WEAKNESS'",
        (cve_id,),
    ).fetchone()["c"]
    surfaces = conn.execute(
        "SELECT COUNT(*) AS c FROM nodes WHERE cve_id = ? AND node_type = 'AttackSurface'",
        (cve_id,),
    ).fetchone()["c"]
    code_contexts = conn.execute(
        "SELECT COUNT(*) AS c FROM nodes WHERE cve_id = ? AND node_type = 'CodeContext'",
        (cve_id,),
    ).fetchone()["c"]
    exploit_patterns = conn.execute(
        "SELECT COUNT(*) AS c FROM nodes WHERE cve_id = ? AND node_type = 'ExploitPattern'",
        (cve_id,),
    ).fetchone()["c"]
    component_apis = conn.execute(
        "SELECT COUNT(DISTINCT target_id) AS c FROM edges WHERE source_id = ? AND relation = 'REQUIRES_API'",
        (cve_id,),
    ).fetchone()["c"]
    detail_chars_row = conn.execute(
        """
        SELECT COALESCE(SUM(d.content_chars), 0) AS chars
        FROM node_details d
        JOIN nodes n ON n.node_id = d.node_id
        WHERE n.cve_id = ?
           OR n.node_id IN (
               SELECT target_id FROM edges
               WHERE source_id = ? AND relation = 'REQUIRES_API'
           )
        """,
        (cve_id, cve_id),
    ).fetchone()
    total_detail_chars = int(detail_chars_row["chars"] or 0)

    has_nuclei = False
    has_patch = False
    for row in conn.execute(
        """
        SELECT node_id, node_type, properties_json, source_type
        FROM nodes
        WHERE cve_id = ? AND node_type IN ('ExploitPattern', 'CodeContext')
        """,
        (cve_id,),
    ).fetchall():
        props: dict[str, Any] = {}
        try:
            parsed = json.loads(row["properties_json"] or "{}")
            if isinstance(parsed, dict):
                props = parsed
        except Exception:
            props = {}
        if row["node_type"] == "ExploitPattern":
            if (
                props.get("pattern_kind") == "nuclei_template"
                or row["source_type"] == "nuclei"
                or str(row["node_id"]).endswith(":nuclei-official")
            ):
                has_nuclei = True
        elif row["node_type"] == "CodeContext":
            if (
                props.get("kind") == "patch_diff"
                or row["source_type"] == "patch"
                or props.get("detail_format") == "diff"
            ):
                has_patch = True

    sparse_reasons: list[str] = []
    if not in_db:
        sparse_reasons.append("missing_cve_node")
    if int(surfaces) == 0:
        sparse_reasons.append("missing_attack_surface")
    if int(code_contexts) == 0 and int(exploit_patterns) == 0:
        sparse_reasons.append("missing_code_and_exploit")

    return {
        "in_db": in_db,
        "products": int(products),
        "weaknesses": int(weaknesses),
        "attack_surfaces": int(surfaces),
        "code_contexts": int(code_contexts),
        "exploit_patterns": int(exploit_patterns),
        "component_apis": int(component_apis),
        "total_detail_chars": total_detail_chars,
        "has_nuclei": has_nuclei,
        "has_patch": has_patch,
        "sparse": bool(sparse_reasons),
        "sparse_reasons": sparse_reasons,
    }


def build_coverage_report(
    store: Any,
    expected_cves: Iterable[str],
) -> dict[str, Any]:
    cves = [str(c).strip().upper() for c in expected_cves]
    per_cve: dict[str, dict[str, Any]] = {}
    for cve_id in cves:
        per_cve[cve_id] = _per_cve_coverage(store, cve_id)

    sparse_cves = [cid for cid in cves if per_cve[cid]["sparse"]]
    sparse_details = {
        cid: per_cve[cid]["sparse_reasons"] for cid in sparse_cves
    }
    totals = {
        "products": sum(v["products"] for v in per_cve.values()),
        "weaknesses": sum(v["weaknesses"] for v in per_cve.values()),
        "attack_surfaces": sum(v["attack_surfaces"] for v in per_cve.values()),
        "code_contexts": sum(v["code_contexts"] for v in per_cve.values()),
        "exploit_patterns": sum(v["exploit_patterns"] for v in per_cve.values()),
        "component_apis": sum(v["component_apis"] for v in per_cve.values()),
        "total_detail_chars": sum(v["total_detail_chars"] for v in per_cve.values()),
        "with_nuclei": sum(1 for v in per_cve.values() if v["has_nuclei"]),
        "with_patch": sum(1 for v in per_cve.values() if v["has_patch"]),
    }
    return {
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "cve_count": len(cves),
        "ingested_count": sum(1 for v in per_cve.values() if v["in_db"]),
        "totals": totals,
        "per_cve": per_cve,
        "sparse_cves": sparse_cves,
        "sparse_details": sparse_details,
    }


def render_coverage_markdown(coverage: dict[str, Any]) -> str:
    lines = [
        "# CVE Knowledge Graph Coverage Report",
        "",
        f"- Generated: {coverage.get('generated_at')}",
        f"- CVEs expected: {coverage.get('cve_count')}",
        f"- CVEs ingested: {coverage.get('ingested_count')}",
        f"- Sparse CVEs: {len(coverage.get('sparse_cves') or [])}",
        "",
        "| CVE | Product | Weakness | Surface | Code | Exploit | API | Detail chars | Nuclei | Patch | Sparse |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | --- |",
    ]
    for cve_id, row in sorted((coverage.get("per_cve") or {}).items()):
        sparse = ", ".join(row.get("sparse_reasons") or []) if row.get("sparse") else ""
        lines.append(
            "| {cve} | {p} | {w} | {s} | {c} | {e} | {a} | {d} | {n} | {patch} | {sparse} |".format(
                cve=cve_id,
                p=row.get("products", 0),
                w=row.get("weaknesses", 0),
                s=row.get("attack_surfaces", 0),
                c=row.get("code_contexts", 0),
                e=row.get("exploit_patterns", 0),
                a=row.get("component_apis", 0),
                d=row.get("total_detail_chars", 0),
                n="yes" if row.get("has_nuclei") else "no",
                patch="yes" if row.get("has_patch") else "no",
                sparse=sparse,
            )
        )
    lines.append("")
    return "\n".join(lines)


def _rate_stats(entries: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(entries)
    top1 = sum(1 for e in entries if e.get("top1"))
    top3 = sum(1 for e in entries if e.get("top3"))
    return {
        "total": total,
        "top1_hits": top1,
        "top3_hits": top3,
        "top1_hit_rate": round(top1 / total, 6) if total else 0.0,
        "top3_hit_rate": round(top3 / total, 6) if total else 0.0,
    }


def evaluate_retrieval(
    store: Any,
    expected_cves: Iterable[str],
) -> dict[str, Any]:
    retriever = FTS5Retriever(store)
    cves = [str(c).strip().upper() for c in expected_cves]
    results: list[dict[str, Any]] = []
    missing_cves: list[str] = []

    for cve_id in cves:
        node = store.get_node(cve_id)
        if node is None or node.node_type.value != "CVE":
            missing_cves.append(cve_id)
            continue
        props = node.properties or {}
        nvd_desc = str(props.get("nvd_description") or "").strip()
        cna_desc = str(props.get("cna_description") or "").strip()
        product_row = store.conn.execute(
            """
            SELECT n.title AS title
            FROM edges e
            JOIN nodes n ON n.node_id = e.target_id
            WHERE e.source_id = ? AND e.relation = 'AFFECTS'
              AND n.node_type = 'Product'
            ORDER BY n.node_id
            LIMIT 1
            """,
            (cve_id,),
        ).fetchone()
        product_title = str(product_row["title"] or "").strip() if product_row else ""
        short_query = " ".join(
            part for part in [product_title, node.title] if part
        ).strip()

        queries: list[tuple[str, str]] = []
        if nvd_desc:
            queries.append(("nvd_description", nvd_desc))
        if cna_desc:
            queries.append(("cna_description", cna_desc))
        if short_query:
            queries.append(("product_title", short_query))

        for query_type, query_text in queries:
            hits = retriever.search(query_text, top_k=3)
            hit_ids = [h.cve_id for h in hits]
            rank = (
                hit_ids.index(cve_id) + 1
                if cve_id in hit_ids
                else None
            )
            results.append(
                {
                    "cve_id": cve_id,
                    "query_type": query_type,
                    "query_excerpt": query_text[:200],
                    "top_ids": hit_ids,
                    "rank": rank,
                    "top1": rank == 1,
                    "top3": rank is not None and rank <= 3,
                    "top_score": hits[0].score if hits else 0.0,
                }
            )

    by_type: dict[str, dict[str, Any]] = {}
    for query_type in ("nvd_description", "cna_description", "product_title"):
        subset = [r for r in results if r["query_type"] == query_type]
        if subset:
            by_type[query_type] = _rate_stats(subset)

    top1_misses = [r for r in results if not r["top1"]]
    top3_misses = [r for r in results if not r["top3"]]
    return {
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "expected_cves": len(cves),
        "missing_cves": missing_cves,
        "overall": _rate_stats(results),
        "by_query_type": by_type,
        "misses": top1_misses,
        "top3_misses": top3_misses,
        "total_queries": len(results),
    }


def run_full_audit(
    store: Any,
    expected_cves: Iterable[str],
    reports_dir: Path | str,
) -> dict[str, Any]:
    """Run leakage, coverage and retrieval audits and write JSON/MD reports."""

    reports_path = Path(reports_dir)
    reports_path.mkdir(parents=True, exist_ok=True)
    cves = [str(c).strip().upper() for c in expected_cves]

    # 1. Leakage audit.
    leakage_report = anti_leakage.audit_database(store)
    leakage_payload = {
        "passed": leakage_report.passed,
        "total_records_scanned": leakage_report.total_records_scanned,
        "hit_count": len(leakage_report.hits),
        "hits": [hit.model_dump(mode="json") for hit in leakage_report.hits],
        "expected_cves": cves,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }
    _write_json(reports_path / "leakage_audit.json", leakage_payload)

    # 2. Coverage report.
    coverage = build_coverage_report(store, cves)
    _write_json(reports_path / "coverage_report.json", coverage)
    (reports_path / "coverage_report.md").write_text(
        render_coverage_markdown(coverage), encoding="utf-8"
    )

    # 3. Retrieval evaluation.
    retrieval = evaluate_retrieval(store, cves)
    _write_json(reports_path / "retrieval_eval.json", retrieval)

    return {
        "leakage": leakage_payload,
        "coverage": coverage,
        "retrieval": retrieval,
    }
