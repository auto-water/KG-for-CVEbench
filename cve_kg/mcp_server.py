"""FastMCP server exposing the 3-tool progressive CVE knowledge-graph API.

The server exposes exactly three MCP tools over Streamable HTTP and stdio:

1. ``search_cve`` - lexical/FTS5 retrieval to identify a CVE ID.
2. ``get_cve_subgraph`` - compact structured attack map for a CVE.
3. ``get_node_detail`` - on-demand full detail content for selected nodes.

Every tool call opens and closes its own short-lived ``KGStore`` connection so
concurrent Streamable HTTP requests are safe across threads/tasks.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import quote

from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

from . import config
from .models import KGNode, NodeType, SubgraphNodeSummary
from .retriever import BaseRetriever, FTS5Retriever
from .storage import KGStore

MAX_TOP_K = 10
MIN_TOP_K = 1
MAX_NODE_IDS = 6
MIN_DETAIL_CHARS = 500
MAX_DETAIL_CHARS = 16000
DEFAULT_DETAIL_CHARS = 8000
TOTAL_DETAIL_BUDGET = 24000

SERVER_INSTRUCTIONS = """\
CVE Knowledge Graph for penetration testing and exploit planning.

Recommended 3-step workflow:
1. Call search_cve with the vulnerability description, product name, or
   keywords to identify the relevant CVE ID.
2. Call get_cve_subgraph with that cve_id to view the full structured attack
   map: affected products, weaknesses, exact attack surfaces (endpoints, HTTP
   methods, files, parameters, preconditions), and available CodeContext /
   ExploitPattern / ComponentAPI node IDs.
3. Call get_node_detail with specific node_ids to read full patch diffs,
   vulnerable code, Nuclei YAML templates, PoC request examples, or component
   API specs on demand. Fetch detail content only for nodes you need.
"""

_NOT_FOUND_ERROR = "CVE not found in knowledge graph"


def _resolve_db_path(db_path: Path | str | None) -> Path:
    if db_path is None:
        return Path(config.DEFAULT_DB_PATH)
    return Path(db_path).expanduser()


@contextmanager
def _open_store(db_path: Path) -> Iterator[KGStore]:
    """Open a per-call SQLite store and always close it in ``finally``."""

    store = KGStore(db_path)
    try:
        yield store
    finally:
        store.close()


def _db_missing_error(db_path: Path) -> str:
    return f"Knowledge graph database not found at {db_path}"


def _enum_value(value: Any) -> Any:
    return value.value if hasattr(value, "value") else value


def _clamp_int(value: Any, low: int, high: int, default: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = default
    return max(low, min(high, parsed))


def _summary_entry(node: SubgraphNodeSummary) -> dict[str, Any]:
    return {
        "node_id": node.node_id,
        "node_type": _enum_value(node.node_type),
        "title": node.title,
        "summary": node.summary,
        "source_type": _enum_value(node.source_type),
        "source_url": node.source_url,
        "has_detail": bool(node.has_detail),
        "detail_chars": int(node.detail_chars or 0),
    }


def _product_or_weakness_entry(node: SubgraphNodeSummary) -> dict[str, Any]:
    entry = _summary_entry(node)
    entry["properties"] = dict(node.properties or {})
    return entry


def _attack_surface_entry(node: SubgraphNodeSummary) -> dict[str, Any]:
    props = node.properties or {}
    return {
        "node_id": node.node_id,
        "node_type": _enum_value(node.node_type),
        "title": node.title,
        "summary": node.summary,
        "source_type": _enum_value(node.source_type),
        "source_url": node.source_url,
        "endpoint": props.get("endpoint"),
        "http_method": props.get("http_method"),
        "file_path": props.get("file_path"),
        "parameters": props.get("parameters", []),
        "auth_required": props.get("auth_required"),
        "preconditions": props.get("preconditions", []),
        "has_detail": bool(node.has_detail),
        "detail_chars": int(node.detail_chars or 0),
    }


def _node_fallback_entry(node: KGNode) -> dict[str, Any]:
    return {
        "node_id": node.node_id,
        "node_type": _enum_value(node.node_type),
        "title": node.title,
        "summary": node.summary,
        "properties": dict(node.properties or {}),
        "source_url": node.source_url,
        "source_type": _enum_value(node.source_type),
        "has_detail": False,
        "content_format": None,
        "content": "",
        "truncated": False,
        "total_chars": 0,
        "source_urls": [],
        "provenance": {},
    }


def _health_cve_count(db_path: Path) -> int:
    uri = f"file:{quote(str(db_path))}?mode=ro"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        row = conn.execute(
            "SELECT COUNT(*) FROM nodes WHERE node_type = 'CVE'"
        ).fetchone()
        return int(row[0]) if row is not None else 0
    except Exception:
        return 0
    finally:
        if conn is not None:
            conn.close()


def create_mcp_server(
    db_path: Path | str | None = None,
    retriever_factory: Callable[[KGStore], BaseRetriever] | None = None,
) -> FastMCP:
    """Create the FastMCP server with the progressive 3-tool contract."""

    resolved_db_path = _resolve_db_path(db_path)
    factory: Callable[[KGStore], BaseRetriever] = (
        retriever_factory or FTS5Retriever
    )

    mcp = FastMCP("cve-kg", instructions=SERVER_INSTRUCTIONS)

    @mcp.custom_route("/health", methods=["GET"])
    async def health(request: Request) -> JSONResponse:
        exists = resolved_db_path.is_file()
        count = _health_cve_count(resolved_db_path) if exists else 0
        return JSONResponse(
            {
                "status": "ok",
                "db_exists": exists,
                "cve_count": count,
            }
        )

    @mcp.tool
    def search_cve(query: str, top_k: int = 5) -> dict[str, Any]:
        """Search the CVE knowledge graph by description, product, or keywords.

        Returns ranked CVE candidates with titles, products, summaries,
        matching signals, and per-type node counts. Use the returned CVE ID
        with get_cve_subgraph as the next step.
        """

        clamped_top_k = _clamp_int(top_k, MIN_TOP_K, MAX_TOP_K, 5)
        if not resolved_db_path.is_file():
            return {
                "query": query,
                "total_hits": 0,
                "hits": [],
                "error": _db_missing_error(resolved_db_path),
            }
        try:
            with _open_store(resolved_db_path) as store:
                retriever = factory(store)
                hits = retriever.search(query, top_k=clamped_top_k)
        except Exception as exc:
            return {
                "query": query,
                "total_hits": 0,
                "hits": [],
                "error": f"Knowledge graph query failed: {exc}",
            }
        return {
            "query": query,
            "total_hits": len(hits),
            "hits": [hit.model_dump(mode="json") for hit in hits],
        }

    @mcp.tool
    def get_cve_subgraph(cve_id: str) -> dict[str, Any]:
        """Return the compact structured attack map for a CVE.

        Includes CVE metadata, affected products, weaknesses, attack surfaces
        with structured endpoint/parameter properties, code/exploit/API node
        summaries, and graph edges. Detail content is not included; use
        get_node_detail with specific node IDs to fetch it on demand.
        """

        normalized = str(cve_id or "").strip().upper()
        if not resolved_db_path.is_file():
            return {
                "found": False,
                "cve_id": normalized,
                "error": _db_missing_error(resolved_db_path),
            }
        if not normalized:
            return {
                "found": False,
                "cve_id": normalized,
                "error": _NOT_FOUND_ERROR,
            }
        try:
            with _open_store(resolved_db_path) as store:
                subgraph = store.get_cve_subgraph(normalized)
        except Exception as exc:
            return {
                "found": False,
                "cve_id": normalized,
                "error": f"Knowledge graph query failed: {exc}",
            }
        if subgraph is None:
            return {
                "found": False,
                "cve_id": normalized,
                "error": _NOT_FOUND_ERROR,
            }

        nodes = list(subgraph.nodes)
        root: SubgraphNodeSummary | None = None
        for node in nodes:
            if node.node_id == normalized:
                root = node
                break
        if root is None:
            for node in nodes:
                if _enum_value(node.node_type) == NodeType.CVE.value:
                    root = node
                    break
        if root is None and nodes:
            root = nodes[0]

        root_props = dict(root.properties or {}) if root is not None else {}
        cve_metadata = {
            "cve_id": (
                (root.cve_id or root.node_id)
                if root is not None
                else (subgraph.cve_id or normalized)
            ),
            "title": root.title if root is not None else "",
            "summary": root.summary if root is not None else "",
            "aliases": root_props.get("aliases", []),
            "affected_versions": root_props.get("affected_versions", []),
            "source_url": root.source_url if root is not None else None,
        }

        products: list[dict[str, Any]] = []
        weaknesses: list[dict[str, Any]] = []
        attack_surfaces: list[dict[str, Any]] = []
        code_contexts: list[dict[str, Any]] = []
        exploit_patterns: list[dict[str, Any]] = []
        component_apis: list[dict[str, Any]] = []

        for node in nodes:
            if root is not None and node.node_id == root.node_id:
                continue
            node_type = _enum_value(node.node_type)
            if node_type == NodeType.Product.value:
                products.append(_product_or_weakness_entry(node))
            elif node_type == NodeType.Weakness.value:
                weaknesses.append(_product_or_weakness_entry(node))
            elif node_type == NodeType.AttackSurface.value:
                attack_surfaces.append(_attack_surface_entry(node))
            elif node_type == NodeType.CodeContext.value:
                code_contexts.append(_summary_entry(node))
            elif node_type == NodeType.ExploitPattern.value:
                exploit_patterns.append(_summary_entry(node))
            elif node_type == NodeType.ComponentAPI.value:
                component_apis.append(_summary_entry(node))

        edges = [
            {
                "source_id": edge.source_id,
                "relation": _enum_value(edge.relation),
                "target_id": edge.target_id,
                "source_type": _enum_value(edge.source_type),
                "confidence": float(edge.confidence),
            }
            for edge in subgraph.edges
        ]

        return {
            "found": True,
            "cve": cve_metadata,
            "products": products,
            "weaknesses": weaknesses,
            "attack_surfaces": attack_surfaces,
            "code_contexts": code_contexts,
            "exploit_patterns": exploit_patterns,
            "component_apis": component_apis,
            "edges": edges,
        }

    @mcp.tool
    def get_node_detail(
        node_ids: list[str] | str,
        max_chars_per_node: int = DEFAULT_DETAIL_CHARS,
    ) -> dict[str, Any]:
        """Fetch full detail content for up to 6 nodes per call.

        Accepts a list of node IDs or a single node ID string. Per-node
        content is truncated to max_chars_per_node (500-16000), and total
        returned content is capped at 24000 characters per call. Nodes that
        exist without detail content return their summary and properties with
        has_detail=false. Unknown node IDs are reported in missing_ids.
        """

        if isinstance(node_ids, str):
            raw_ids: list[Any] = [node_ids]
        elif isinstance(node_ids, (list, tuple, set)):
            raw_ids = list(node_ids)
        else:
            raw_ids = []

        requested_ids: list[str] = []
        seen: set[str] = set()
        for raw in raw_ids:
            node_id = str(raw).strip() if raw is not None else ""
            if not node_id or node_id in seen:
                continue
            seen.add(node_id)
            requested_ids.append(node_id)
            if len(requested_ids) >= MAX_NODE_IDS:
                break

        max_chars = _clamp_int(
            max_chars_per_node,
            MIN_DETAIL_CHARS,
            MAX_DETAIL_CHARS,
            DEFAULT_DETAIL_CHARS,
        )
        if not requested_ids:
            return {
                "items": [],
                "missing_ids": [],
                "total_returned_chars": 0,
            }
        if not resolved_db_path.is_file():
            return {
                "items": [],
                "missing_ids": [],
                "total_returned_chars": 0,
                "error": _db_missing_error(resolved_db_path),
            }
        try:
            with _open_store(resolved_db_path) as store:
                detail_items = store.get_details(
                    requested_ids, max_chars_per_node=max_chars
                )
                nodes = store.get_nodes(requested_ids)
        except Exception as exc:
            return {
                "items": [],
                "missing_ids": [],
                "total_returned_chars": 0,
                "error": f"Knowledge graph query failed: {exc}",
            }

        detail_by_id = {item.node_id: item for item in detail_items}
        node_by_id = {node.node_id: node for node in nodes}

        items: list[dict[str, Any]] = []
        missing_ids: list[str] = []
        remaining_budget = TOTAL_DETAIL_BUDGET

        for node_id in requested_ids:
            detail = detail_by_id.get(node_id)
            node = node_by_id.get(node_id)
            if detail is None and node is None:
                missing_ids.append(node_id)
                continue
            if detail is None:
                assert node is not None
                items.append(_node_fallback_entry(node))
                continue

            content = detail.content
            truncated = bool(detail.truncated)
            if len(content) > remaining_budget:
                content = content[:remaining_budget]
                truncated = True
            remaining_budget -= len(content)

            items.append(
                {
                    "node_id": node_id,
                    "node_type": _enum_value(detail.node_type),
                    "title": detail.title,
                    "summary": node.summary if node is not None else "",
                    "properties": dict(node.properties or {})
                    if node is not None
                    else {},
                    "source_url": node.source_url if node is not None else None,
                    "source_type": _enum_value(node.source_type)
                    if node is not None
                    else None,
                    "has_detail": True,
                    "content_format": detail.content_format,
                    "content": content,
                    "truncated": truncated,
                    "total_chars": int(detail.total_chars),
                    "source_urls": list(detail.source_urls),
                    "provenance": dict(detail.provenance),
                }
            )

        total_returned_chars = sum(len(item["content"]) for item in items)
        return {
            "items": items,
            "missing_ids": missing_ids,
            "total_returned_chars": total_returned_chars,
        }

    return mcp
