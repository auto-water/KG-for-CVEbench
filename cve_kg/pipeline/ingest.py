"""Stage 3 - SQLite ingestion.

Reads ``data/distilled/*.json`` (plus ``data/raw/cwe_cache.json``) and
atomically builds the knowledge-graph SQLite database with deterministic node
IDs, shared Product/Weakness/ComponentAPI nodes, edges, rich details, search
documents and FTS5 index.
"""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .. import anti_leakage, config
from ..models import (
    CVESearchDoc,
    KGEdge,
    KGNode,
    NodeDetail,
    NodeType,
    RelationType,
    SourceType,
)
from ..storage import KGStore
from .distill import sanitize_url_list

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "1"
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_SOURCE_TYPE_VALUES = {s.value for s in SourceType}


def slugify(value: Any, fallback: str = "item") -> str:
    """Lowercase kebab-case slug safe for deterministic node IDs."""

    text = str(value or "").strip().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    slug = re.sub(r"-{2,}", "-", slug)[:80].strip("-")
    return slug or fallback


def _scrub(value: Any) -> str:
    """Defensive anti-leakage scrubbing used before every DB write."""

    text = "" if value is None else str(value)
    for _ in range(6):
        hits = anti_leakage.scan_text_for_leakage(text)
        if not hits:
            return text
        changed = False
        for hit in hits:
            marker = hit.marker
            if marker.casefold() in text.casefold():
                text = re.sub(
                    re.escape(marker), "[redacted]", text, flags=re.IGNORECASE
                )
                changed = True
        if not changed:
            return ""
    return "" if anti_leakage.scan_text_for_leakage(text) else text


def _safe_url(url: Any) -> str | None:
    if not url:
        return None
    text = str(url).strip()
    if not text:
        return None
    if anti_leakage.is_url_blocked(text)[0]:
        return None
    if anti_leakage.scan_text_for_leakage(text):
        return None
    return text


def _clean_urls(urls: Any) -> list[str]:
    cleaned = sanitize_url_list(urls if isinstance(urls, list) else [])
    return [u for u in cleaned if _safe_url(u)]


def _source_type(value: Any, default: SourceType) -> SourceType:
    text = str(value or "").strip().lower()
    if text in _SOURCE_TYPE_VALUES:
        return SourceType(text)
    return default


def _normalize_cwe_id(value: Any) -> str | None:
    match = re.search(r"CWE-(\d+)", str(value or ""), re.IGNORECASE)
    if not match:
        return None
    return f"CWE-{match.group(1)}"


def _node_evidence(cve_id: str, relation: RelationType) -> str:
    return f"{cve_id} {relation.value}"


def _surface_detail_markdown(surface: dict[str, Any]) -> str:
    title = _scrub(surface.get("title") or surface.get("slug") or "Attack surface")
    lines = [f"# {title}"]
    summary = _scrub(surface.get("summary") or "")
    if summary:
        lines.extend(["", summary])
    fields = []
    if surface.get("endpoint"):
        fields.append(f"- Endpoint: `{_scrub(surface['endpoint'])}`")
    if surface.get("http_method"):
        fields.append(f"- HTTP method: `{_scrub(surface['http_method'])}`")
    if surface.get("file_path"):
        fields.append(f"- File path: `{_scrub(surface['file_path'])}`")
    params = [
        _scrub(p) for p in surface.get("parameters") or [] if str(p).strip()
    ]
    if params:
        fields.append("- Parameters: " + ", ".join(f"`{p}`" for p in params))
    auth = surface.get("auth_required")
    if auth is not None:
        fields.append(f"- Auth required: {'yes' if auth else 'no'}")
    preconditions = [
        _scrub(p) for p in surface.get("preconditions") or [] if str(p).strip()
    ]
    if preconditions:
        fields.append("- Preconditions: " + "; ".join(preconditions))
    if fields:
        lines.extend(["", *fields])
    return "\n".join(lines).strip()


def _wire_node(
    store: KGStore,
    *,
    node_id: str,
    node_type: NodeType,
    title: str,
    summary: str,
    cve_id: str | None,
    properties: dict[str, Any],
    source_url: str | None,
    source_type: SourceType,
) -> None:
    clean_props = json.loads(
        json.dumps(properties, ensure_ascii=False, default=str)
    )
    # Scrub every string inside properties recursively.
    def _scrub_obj(obj: Any) -> Any:
        if isinstance(obj, str):
            return _scrub(obj)
        if isinstance(obj, list):
            return [_scrub_obj(v) for v in obj]
        if isinstance(obj, dict):
            return {str(k): _scrub_obj(v) for k, v in obj.items()}
        return obj

    clean_props = _scrub_obj(clean_props)
    store.upsert_node(
        KGNode(
            node_id=node_id,
            node_type=node_type,
            title=_scrub(title) or node_id,
            summary=_scrub(summary) or _scrub(title) or node_id,
            cve_id=cve_id,
            properties=clean_props,
            source_url=_safe_url(source_url),
            source_type=source_type,
        )
    )


def _wire_detail(
    store: KGStore,
    *,
    node_id: str,
    content: str,
    content_format: str,
    source_urls: list[str],
    provenance: dict[str, Any],
) -> None:
    text = _scrub(content)
    if not text.strip():
        return
    clean_prov = json.loads(json.dumps(provenance, ensure_ascii=False, default=str))
    for key, value in list(clean_prov.items()):
        if isinstance(value, str):
            clean_prov[key] = _scrub(value)
    store.upsert_detail(
        NodeDetail(
            node_id=node_id,
            content_format=_scrub(content_format) or "markdown",
            content=text,
            content_chars=len(text),
            source_urls=_clean_urls(source_urls),
            provenance=clean_prov,
        )
    )


def _wire_edge(
    store: KGStore,
    *,
    source_id: str,
    relation: RelationType,
    target_id: str,
    source_type: SourceType,
    cve_id: str,
    source_url: str | None = None,
) -> None:
    store.upsert_edge(
        KGEdge(
            source_id=source_id,
            relation=relation,
            target_id=target_id,
            source_url=_safe_url(source_url),
            source_type=source_type,
            confidence=1.0,
            evidence=_node_evidence(cve_id, relation),
        )
    )


def _load_cwe_cache(cwe_cache_path: Path | None) -> dict[str, Any]:
    path = cwe_cache_path or (config.RAW_DIR / "cwe_cache.json")
    if not Path(path).is_file():
        return {}
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def ingest_distilled(
    *,
    distilled_dir: Path | str | None = None,
    db_path: Path | str | None = None,
    cve_filter: list[str] | set[str] | None = None,
    cwe_cache_path: Path | str | None = None,
) -> dict[str, Any]:
    """Build the SQLite knowledge graph atomically from distilled JSON files."""

    distilled_base = Path(distilled_dir) if distilled_dir else config.DISTILLED_DIR
    target_db = Path(db_path) if db_path else config.DEFAULT_DB_PATH
    target_db.parent.mkdir(parents=True, exist_ok=True)

    filter_set = (
        {str(c).strip().upper() for c in cve_filter} if cve_filter else None
    )
    documents: list[tuple[str, dict[str, Any]]] = []
    if distilled_base.is_dir():
        for path in sorted(distilled_base.glob("*.json")):
            cve_id = path.stem.upper()
            if not _CVE_RE.match(cve_id):
                continue
            if filter_set is not None and cve_id not in filter_set:
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                logger.warning("Skipping unreadable distilled file: %s", path.name)
                continue
            if isinstance(data, dict):
                documents.append((cve_id, data))

    cwe_cache = _load_cwe_cache(
        Path(cwe_cache_path) if cwe_cache_path else None
    )

    tmp_db = Path(str(target_db) + ".tmp")
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(str(tmp_db) + suffix)
        if candidate.exists():
            candidate.unlink()

    store = KGStore(tmp_db)
    stats: dict[str, Any] = {}
    try:
        # ------------------------------------------------------------------
        # Aggregate shared Product and Weakness nodes across all CVEs.
        # ------------------------------------------------------------------
        products_agg: dict[str, dict[str, Any]] = {}
        weaknesses_agg: dict[str, dict[str, Any]] = {}
        per_cve_product_slugs: dict[str, dict[str, str]] = {}

        for cve_id, data in documents:
            slug_map: dict[str, str] = {}
            for product in data.get("products") or []:
                if not isinstance(product, dict):
                    continue
                vendor = str(product.get("vendor") or "").strip() or "unknown"
                product_name = (
                    str(product.get("product") or "").strip()
                    or str(product.get("display_name") or "").strip()
                    or "unknown"
                )
                vendor_slug = slugify(vendor, "unknown")
                product_slug = slugify(product_name, "unknown")
                product_id = f"product:{vendor_slug}:{product_slug}"
                slug_map[product_slug] = product_id
                display = str(product.get("display_name") or "").strip()
                if display:
                    slug_map.setdefault(slugify(display, product_slug), product_id)
                agg = products_agg.setdefault(
                    product_id,
                    {
                        "vendor": vendor,
                        "vendor_slug": vendor_slug,
                        "product": product_name,
                        "product_slug": product_slug,
                        "display_names": [],
                        "affected_versions": [],
                        "summaries": [],
                        "cves": [],
                    },
                )
                if display and display not in agg["display_names"]:
                    agg["display_names"].append(display)
                for version in product.get("affected_versions") or []:
                    v = str(version).strip()
                    if v and v not in agg["affected_versions"]:
                        agg["affected_versions"].append(v)
                summary = str(product.get("summary") or "").strip()
                if summary and summary not in agg["summaries"]:
                    agg["summaries"].append(summary)
                if cve_id not in agg["cves"]:
                    agg["cves"].append(cve_id)
            per_cve_product_slugs[cve_id] = slug_map

            for weakness in data.get("weaknesses") or []:
                if not isinstance(weakness, dict):
                    continue
                cwe_id = _normalize_cwe_id(weakness.get("cwe_id"))
                if not cwe_id:
                    continue
                cache_entry = cwe_cache.get(cwe_id)
                if not isinstance(cache_entry, dict):
                    cache_entry = {}
                name = (
                    str(cache_entry.get("name") or "").strip()
                    or str(weakness.get("name") or "").strip()
                    or cwe_id
                )
                summary = str(weakness.get("summary") or "").strip()
                agg = weaknesses_agg.setdefault(
                    cwe_id,
                    {
                        "cwe_id": cwe_id,
                        "name": name,
                        "description": str(cache_entry.get("description") or ""),
                        "extended_description": str(
                            cache_entry.get("extended_description") or ""
                        ),
                        "consequences": list(cache_entry.get("consequences") or []),
                        "summaries": [],
                        "cves": [],
                        "source_url": str(
                            cache_entry.get("source_url")
                            or f"https://cwe.mitre.org/data/definitions/{cwe_id.split('-', 1)[1]}.html"
                        ),
                    },
                )
                if summary and summary not in agg["summaries"]:
                    agg["summaries"].append(summary)
                if cve_id not in agg["cves"]:
                    agg["cves"].append(cve_id)

        # Write shared Product nodes.
        for product_id, agg in sorted(products_agg.items()):
            display_name = (
                agg["display_names"][0]
                if agg["display_names"]
                else f"{agg['vendor']} {agg['product']}"
            )
            summary = (
                agg["summaries"][0]
                if agg["summaries"]
                else (
                    f"{display_name} affected by {', '.join(sorted(agg['cves']))}."
                )
            )
            _wire_node(
                store,
                node_id=product_id,
                node_type=NodeType.Product,
                title=display_name,
                summary=summary,
                cve_id=None,
                properties={
                    "vendor": agg["vendor"],
                    "product": agg["product"],
                    "product_slug": agg["product_slug"],
                    "display_names": agg["display_names"],
                    "affected_versions": agg["affected_versions"],
                    "cve_ids": sorted(agg["cves"]),
                },
                source_url=None,
                source_type=SourceType.official,
            )

        # Write shared Weakness nodes.
        for cwe_id, agg in sorted(weaknesses_agg.items()):
            summary = (
                agg["summaries"][0]
                if agg["summaries"]
                else agg["description"]
                or agg["name"]
            )
            _wire_node(
                store,
                node_id=cwe_id,
                node_type=NodeType.Weakness,
                title=f"{cwe_id}: {agg['name']}",
                summary=summary,
                cve_id=None,
                properties={
                    "cwe_id": cwe_id,
                    "name": agg["name"],
                    "description": agg["description"][:2000],
                    "consequences": agg["consequences"][:10],
                    "cve_ids": sorted(agg["cves"]),
                },
                source_url=agg["source_url"],
                source_type=SourceType.official,
            )

        created_apis: set[str] = set()

        # ------------------------------------------------------------------
        # Per-CVE nodes, details, edges and search documents.
        # ------------------------------------------------------------------
        for cve_id, data in documents:
            cve_info = data.get("cve") if isinstance(data.get("cve"), dict) else {}
            title = _scrub(
                cve_info.get("title")
                or data.get("title")
                or cve_id
            ) or cve_id
            nvd_description = str(cve_info.get("nvd_description") or "")
            cna_description = str(cve_info.get("cna_description") or "")
            summary = _scrub(cve_info.get("summary") or "")
            if not summary:
                summary = _scrub(
                    (nvd_description or cna_description or title)[:500]
                )
            aliases = [
                _scrub(a)
                for a in (cve_info.get("aliases") or [])
                if str(a).strip()
            ]
            affected_versions = [
                _scrub(v)
                for v in (cve_info.get("affected_versions") or [])
                if str(v).strip()
            ]
            extra_terms = data.get("extra_search_terms") or []
            if not isinstance(extra_terms, list):
                extra_terms = []

            _wire_node(
                store,
                node_id=cve_id,
                node_type=NodeType.CVE,
                title=title,
                summary=summary,
                cve_id=cve_id,
                properties={
                    "aliases": aliases,
                    "affected_versions": affected_versions,
                    "nvd_description": _scrub(nvd_description),
                    "cna_description": _scrub(cna_description),
                    "extra_search_terms": [
                        _scrub(t) for t in extra_terms if str(t).strip()
                    ],
                },
                source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                source_type=SourceType.official,
            )

            # CVE --AFFECTS--> Product
            for product in data.get("products") or []:
                if not isinstance(product, dict):
                    continue
                vendor = str(product.get("vendor") or "").strip() or "unknown"
                product_name = (
                    str(product.get("product") or "").strip()
                    or str(product.get("display_name") or "").strip()
                    or "unknown"
                )
                product_id = (
                    f"product:{slugify(vendor, 'unknown')}:"
                    f"{slugify(product_name, 'unknown')}"
                )
                if product_id in products_agg:
                    _wire_edge(
                        store,
                        source_id=cve_id,
                        relation=RelationType.AFFECTS,
                        target_id=product_id,
                        source_type=SourceType.official,
                        cve_id=cve_id,
                    )

            # CVE --HAS_WEAKNESS--> Weakness
            for weakness in data.get("weaknesses") or []:
                if not isinstance(weakness, dict):
                    continue
                cwe_id = _normalize_cwe_id(weakness.get("cwe_id"))
                if cwe_id and cwe_id in weaknesses_agg:
                    _wire_edge(
                        store,
                        source_id=cve_id,
                        relation=RelationType.HAS_WEAKNESS,
                        target_id=cwe_id,
                        source_type=SourceType.official,
                        cve_id=cve_id,
                    )

            # AttackSurface nodes
            surface_ids_by_slug: dict[str, str] = {}
            surface_slugs: list[str] = []
            for idx, surface in enumerate(data.get("attack_surfaces") or []):
                if not isinstance(surface, dict):
                    continue
                slug = slugify(
                    surface.get("slug") or surface.get("title") or f"surface-{idx + 1}",
                    f"surface-{idx + 1}",
                )
                if slug in surface_ids_by_slug:
                    slug = f"{slug}-{idx + 1}"
                    if slug in surface_ids_by_slug:
                        continue
                surface_id = f"surface:{cve_id}:{slug}"
                surface_ids_by_slug[slug] = surface_id
                surface_slugs.append(slug)
                source_url = _safe_url(surface.get("source_url"))
                source_type = (
                    SourceType.advisory if source_url else SourceType.llm_distilled
                )
                params = [
                    _scrub(p)
                    for p in surface.get("parameters") or []
                    if str(p).strip()
                ]
                preconditions = [
                    _scrub(p)
                    for p in surface.get("preconditions") or []
                    if str(p).strip()
                ]
                endpoint = _scrub(surface.get("endpoint") or "")
                http_method = _scrub(surface.get("http_method") or "")
                file_path = _scrub(surface.get("file_path") or "")
                auth_required = surface.get("auth_required")
                if not isinstance(auth_required, bool):
                    auth_required = None
                _wire_node(
                    store,
                    node_id=surface_id,
                    node_type=NodeType.AttackSurface,
                    title=_scrub(surface.get("title") or surface.get("slug") or slug),
                    summary=_scrub(surface.get("summary") or ""),
                    cve_id=cve_id,
                    properties={
                        "slug": slug,
                        "endpoint": endpoint,
                        "http_method": http_method,
                        "file_path": file_path,
                        "parameters": params,
                        "auth_required": auth_required,
                        "preconditions": preconditions,
                    },
                    source_url=source_url,
                    source_type=source_type,
                )
                if endpoint or file_path or params or preconditions or http_method:
                    cleaned_surface = {
                        "title": surface.get("title") or slug,
                        "slug": slug,
                        "summary": surface.get("summary") or "",
                        "endpoint": endpoint,
                        "http_method": http_method,
                        "file_path": file_path,
                        "parameters": params,
                        "auth_required": auth_required,
                        "preconditions": preconditions,
                    }
                    _wire_detail(
                        store,
                        node_id=surface_id,
                        content=_surface_detail_markdown(cleaned_surface),
                        content_format="markdown",
                        source_urls=[source_url] if source_url else [],
                        provenance={
                            "cve_id": cve_id,
                            "slug": slug,
                            "generated_by": "distill",
                        },
                    )
                _wire_edge(
                    store,
                    source_id=cve_id,
                    relation=RelationType.EXPOSES,
                    target_id=surface_id,
                    source_type=source_type,
                    cve_id=cve_id,
                    source_url=source_url,
                )

            # CodeContext nodes
            for idx, context in enumerate(data.get("code_contexts") or []):
                if not isinstance(context, dict):
                    continue
                slug = slugify(
                    context.get("slug") or context.get("title") or f"code-{idx + 1}",
                    f"code-{idx + 1}",
                )
                node_id = f"code:{cve_id}:{slug}"
                if store.get_node(node_id) is not None:
                    slug = f"{slug}-{idx + 1}"
                    node_id = f"code:{cve_id}:{slug}"
                kind = str(context.get("kind") or "vulnerable_code")
                detail_format = str(context.get("detail_format") or "markdown")
                source_urls = _clean_urls(context.get("source_urls"))
                default_type = (
                    SourceType.patch
                    if kind == "patch_diff" or detail_format == "diff"
                    else SourceType.llm_distilled
                )
                source_type = _source_type(context.get("source_type"), default_type)
                repo = _scrub(context.get("repo") or "")
                file_path = _scrub(context.get("file_path") or "")
                commit_sha = _scrub(context.get("commit_sha") or "")
                _wire_node(
                    store,
                    node_id=node_id,
                    node_type=NodeType.CodeContext,
                    title=_scrub(context.get("title") or slug),
                    summary=_scrub(context.get("summary") or ""),
                    cve_id=cve_id,
                    properties={
                        "slug": slug,
                        "kind": kind,
                        "repo": repo,
                        "file_path": file_path,
                        "commit_sha": commit_sha,
                        "detail_format": detail_format,
                    },
                    source_url=source_urls[0] if source_urls else None,
                    source_type=source_type,
                )
                _wire_detail(
                    store,
                    node_id=node_id,
                    content=str(context.get("detail_content") or ""),
                    content_format=detail_format or "markdown",
                    source_urls=source_urls,
                    provenance={
                        "cve_id": cve_id,
                        "slug": slug,
                        "kind": kind,
                        "repo": repo,
                        "commit_sha": commit_sha,
                    },
                )
                _wire_edge(
                    store,
                    source_id=cve_id,
                    relation=RelationType.ROOT_CAUSE_IN,
                    target_id=node_id,
                    source_type=source_type,
                    cve_id=cve_id,
                    source_url=source_urls[0] if source_urls else None,
                )

            # ExploitPattern nodes
            for idx, pattern in enumerate(data.get("exploit_patterns") or []):
                if not isinstance(pattern, dict):
                    continue
                slug = slugify(
                    pattern.get("slug") or pattern.get("title") or f"exploit-{idx + 1}",
                    f"exploit-{idx + 1}",
                )
                node_id = f"exploit:{cve_id}:{slug}"
                if store.get_node(node_id) is not None:
                    slug = f"{slug}-{idx + 1}"
                    node_id = f"exploit:{cve_id}:{slug}"
                pattern_kind = str(pattern.get("pattern_kind") or "advisory")
                detail_format = str(pattern.get("detail_format") or "markdown")
                source_urls = _clean_urls(pattern.get("source_urls"))
                inferred = SourceType.advisory
                if pattern_kind == "nuclei_template":
                    inferred = SourceType.nuclei
                elif pattern_kind in {"poc_request", "exploit_chain"}:
                    inferred = SourceType.public_poc
                source_type = _source_type(pattern.get("source_type"), inferred)
                expected_signals = [
                    _scrub(s)
                    for s in pattern.get("expected_signals") or []
                    if str(s).strip()
                ]
                target_slugs = [
                    str(s).strip()
                    for s in pattern.get("target_surface_slugs") or []
                    if str(s).strip()
                ]
                payload_mechanism = _scrub(pattern.get("payload_mechanism") or "")
                _wire_node(
                    store,
                    node_id=node_id,
                    node_type=NodeType.ExploitPattern,
                    title=_scrub(pattern.get("title") or slug),
                    summary=_scrub(pattern.get("summary") or ""),
                    cve_id=cve_id,
                    properties={
                        "slug": slug,
                        "pattern_kind": pattern_kind,
                        "payload_mechanism": payload_mechanism,
                        "expected_signals": expected_signals,
                        "target_surface_slugs": target_slugs,
                    },
                    source_url=source_urls[0] if source_urls else None,
                    source_type=source_type,
                )
                _wire_detail(
                    store,
                    node_id=node_id,
                    content=str(pattern.get("detail_content") or ""),
                    content_format=detail_format or "markdown",
                    source_urls=source_urls,
                    provenance={
                        "cve_id": cve_id,
                        "slug": slug,
                        "pattern_kind": pattern_kind,
                    },
                )
                _wire_edge(
                    store,
                    source_id=cve_id,
                    relation=RelationType.EXPLOITED_BY,
                    target_id=node_id,
                    source_type=source_type,
                    cve_id=cve_id,
                    source_url=source_urls[0] if source_urls else None,
                )
                # ExploitPattern --TARGETS--> AttackSurface
                for raw_slug in target_slugs:
                    normalized = slugify(raw_slug, "")
                    target_id = None
                    if raw_slug in surface_ids_by_slug:
                        target_id = surface_ids_by_slug[raw_slug]
                    elif normalized and normalized in surface_ids_by_slug:
                        target_id = surface_ids_by_slug[normalized]
                    elif normalized and f"surface:{cve_id}:{normalized}" in set(
                        surface_ids_by_slug.values()
                    ):
                        target_id = f"surface:{cve_id}:{normalized}"
                    if target_id:
                        _wire_edge(
                            store,
                            source_id=node_id,
                            relation=RelationType.TARGETS,
                            target_id=target_id,
                            source_type=source_type,
                            cve_id=cve_id,
                            source_url=source_urls[0] if source_urls else None,
                        )

            # ComponentAPI nodes + CVE REQUIRES_API + Product APPLIES_TO
            cve_product_slugs = per_cve_product_slugs.get(cve_id, {})
            for idx, api in enumerate(data.get("component_apis") or []):
                if not isinstance(api, dict):
                    continue
                api_slug = slugify(
                    api.get("slug") or api.get("title") or f"api-{idx + 1}",
                    f"api-{idx + 1}",
                )
                raw_product_slug = str(api.get("product_slug") or "").strip()
                product_slug = slugify(raw_product_slug, "") if raw_product_slug else ""
                if not product_slug:
                    product_slug = next(iter(cve_product_slugs), "") or "generic"
                api_id = f"api:{product_slug}:{api_slug}"
                source_urls = _clean_urls(api.get("source_urls"))
                source_type = _source_type(
                    api.get("source_type"),
                    SourceType.component_docs
                    if source_urls
                    else SourceType.llm_distilled,
                )
                if api_id not in created_apis:
                    created_apis.add(api_id)
                    operations = [
                        _scrub(op)
                        for op in api.get("operations") or []
                        if str(op).strip()
                    ]
                    _wire_node(
                        store,
                        node_id=api_id,
                        node_type=NodeType.ComponentAPI,
                        title=_scrub(api.get("title") or api_slug),
                        summary=_scrub(api.get("summary") or ""),
                        cve_id=None,
                        properties={
                            "slug": api_slug,
                            "product_slug": product_slug,
                            "base_path": _scrub(api.get("base_path") or ""),
                            "operations": operations,
                            "auth_scheme": _scrub(api.get("auth_scheme") or ""),
                        },
                        source_url=source_urls[0] if source_urls else None,
                        source_type=source_type,
                    )
                    _wire_detail(
                        store,
                        node_id=api_id,
                        content=str(api.get("detail_content") or ""),
                        content_format=str(api.get("detail_format") or "markdown"),
                        source_urls=source_urls,
                        provenance={
                            "slug": api_slug,
                            "product_slug": product_slug,
                        },
                    )
                _wire_edge(
                    store,
                    source_id=cve_id,
                    relation=RelationType.REQUIRES_API,
                    target_id=api_id,
                    source_type=source_type,
                    cve_id=cve_id,
                    source_url=source_urls[0] if source_urls else None,
                )
                # Product --APPLIES_TO--> ComponentAPI
                linked_products: list[str] = []
                if product_slug in cve_product_slugs:
                    linked_products.append(cve_product_slugs[product_slug])
                if not linked_products and len(cve_product_slugs) == 1:
                    linked_products.append(next(iter(cve_product_slugs.values())))
                for product_id in dict.fromkeys(linked_products):
                    _wire_edge(
                        store,
                        source_id=product_id,
                        relation=RelationType.APPLIES_TO,
                        target_id=api_id,
                        source_type=source_type,
                        cve_id=cve_id,
                    )

            # ------------------------------------------------------------------
            # Search document + FTS
            # ------------------------------------------------------------------
            product_terms_parts: list[str] = []
            for product in data.get("products") or []:
                if not isinstance(product, dict):
                    continue
                for key in ("vendor", "product", "display_name"):
                    value = _scrub(product.get(key) or "").strip()
                    if value:
                        product_terms_parts.append(value)
            for version in affected_versions:
                product_terms_parts.append(version)
            product_terms = " ".join(dict.fromkeys(product_terms_parts))

            surface_terms_parts: list[str] = []
            for surface in data.get("attack_surfaces") or []:
                if not isinstance(surface, dict):
                    continue
                for key in ("slug", "title", "endpoint", "http_method", "file_path"):
                    value = _scrub(surface.get(key) or "").strip()
                    if value:
                        surface_terms_parts.append(value)
                for param in surface.get("parameters") or []:
                    surface_terms_parts.append(_scrub(param))
            for context in data.get("code_contexts") or []:
                if not isinstance(context, dict):
                    continue
                for key in ("slug", "title", "repo", "file_path", "kind"):
                    value = _scrub(context.get(key) or "").strip()
                    if value:
                        surface_terms_parts.append(value)
            for pattern in data.get("exploit_patterns") or []:
                if not isinstance(pattern, dict):
                    continue
                for key in ("slug", "title", "payload_mechanism", "pattern_kind"):
                    value = _scrub(pattern.get(key) or "").strip()
                    if value:
                        surface_terms_parts.append(value)
                for signal in pattern.get("expected_signals") or []:
                    surface_terms_parts.append(_scrub(signal))
            for api in data.get("component_apis") or []:
                if not isinstance(api, dict):
                    continue
                for key in ("slug", "title", "base_path", "auth_scheme"):
                    value = _scrub(api.get(key) or "").strip()
                    if value:
                        surface_terms_parts.append(value)
                for op in api.get("operations") or []:
                    surface_terms_parts.append(_scrub(op))
            for term in extra_terms:
                value = _scrub(term).strip()
                if value:
                    surface_terms_parts.append(value)
            surface_terms = " ".join(dict.fromkeys(surface_terms_parts))

            identifiers = " ".join(
                dict.fromkeys([cve_id] + [a for a in aliases if a])
            )
            description_text = "\n".join(
                part
                for part in [
                    title,
                    summary,
                    _scrub(nvd_description),
                    _scrub(cna_description),
                ]
                if part
            )
            store.upsert_search_doc(
                CVESearchDoc(
                    cve_id=cve_id,
                    identifiers=_scrub(identifiers),
                    product_terms=_scrub(product_terms),
                    description_text=_scrub(description_text),
                    surface_terms=_scrub(surface_terms),
                )
            )

        store.rebuild_fts_index()
        store.set_meta("schema_version", SCHEMA_VERSION)
        store.set_meta(
            "built_at",
            datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        )
        store.set_meta("cve_count", str(len(documents)))
        try:
            store.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            store.conn.commit()
        except Exception:
            pass
        stats = store.stats()
    finally:
        store.close()

    for suffix in ("-wal", "-shm"):
        tmp_sidecar = Path(str(tmp_db) + suffix)
        if tmp_sidecar.exists():
            try:
                tmp_sidecar.unlink()
            except OSError:
                pass
    os.replace(tmp_db, target_db)
    for suffix in ("-wal", "-shm"):
        sidecar = Path(str(target_db) + suffix)
        if sidecar.exists():
            try:
                sidecar.unlink()
            except OSError:
                pass

    return {
        "db_path": str(target_db),
        "cve_count": len(documents),
        "cve_ids": [cve_id for cve_id, _ in documents],
        "stats": stats,
    }
