from __future__ import annotations

import asyncio
import json
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest
from fastmcp import Client

from cve_kg.mcp_server import (
    TOTAL_DETAIL_BUDGET,
    create_mcp_server,
)
from cve_kg.models import (
    CVESearchDoc,
    KGEdge,
    KGNode,
    NodeDetail,
    NodeType,
    RelationType,
    SourceType,
)
from cve_kg.storage import KGStore

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RUN_SERVER_SCRIPT = PROJECT_ROOT / "scripts" / "run_mcp_server.py"

CVE_A = "CVE-2024-1111"
CVE_B = "CVE-2024-2222"

DETAIL_SENTINEL_ATTACK = "ATTACK_SURFACE_DETAIL_SENTINEL_ALPHA"
DETAIL_SENTINEL_PATCH = "PATCH_DIFF_DETAIL_SENTINEL_BETA"
DETAIL_SENTINEL_NUCLEI = "NUCLEI_TEMPLATE_DETAIL_SENTINEL_GAMMA"
DETAIL_SENTINEL_API = "COMPONENT_API_DETAIL_SENTINEL_DELTA"


def _node(
    node_id: str,
    node_type: NodeType,
    *,
    cve_id: str | None = None,
    title: str,
    summary: str,
    properties: dict | None = None,
    source_url: str | None = None,
    source_type: SourceType = SourceType.official,
) -> KGNode:
    return KGNode(
        node_id=node_id,
        node_type=node_type,
        title=title,
        summary=summary,
        cve_id=cve_id,
        properties=properties or {},
        source_url=source_url,
        source_type=source_type,
    )


def _edge(
    source_id: str,
    relation: RelationType,
    target_id: str,
    *,
    source_type: SourceType = SourceType.official,
    confidence: float = 1.0,
) -> KGEdge:
    return KGEdge(
        source_id=source_id,
        relation=relation,
        target_id=target_id,
        source_type=source_type,
        confidence=confidence,
    )


def _seed_db(db_path: Path) -> Path:
    with KGStore(db_path) as store:
        # --- CVE A with all 7 node types --------------------------------
        store.upsert_node(
            _node(
                CVE_A,
                NodeType.CVE,
                cve_id=CVE_A,
                title="Acme Gateway Diagnostics Command Injection",
                summary=(
                    "The Acme Gateway diagnostics ping endpoint passes the host "
                    "parameter to a shell command without sanitization, allowing "
                    "authenticated command injection."
                ),
                properties={
                    "aliases": ["GHSA-aaaa-bbbb-cccc"],
                    "affected_versions": ["1.0.0", "1.2.3"],
                },
                source_url="https://nvd.nist.gov/vuln/detail/CVE-2024-1111",
            )
        )
        store.upsert_node(
            _node(
                "product-acme-gateway",
                NodeType.Product,
                cve_id=CVE_A,
                title="Acme Gateway",
                summary="Acme Gateway edge appliance firmware.",
                properties={"vendor": "Acme", "product": "Gateway"},
            )
        )
        store.upsert_node(
            _node(
                "weakness-cwe78",
                NodeType.Weakness,
                cve_id=CVE_A,
                title="CWE-78 OS Command Injection",
                summary="Improper neutralization of special elements in shell.",
                properties={"cwe_id": "CWE-78"},
            )
        )
        store.upsert_node(
            _node(
                "attack-surface-ping",
                NodeType.AttackSurface,
                cve_id=CVE_A,
                title="POST /api/v1/diagnostics/ping",
                summary="Diagnostics ping handler invokes shell with host input.",
                properties={
                    "endpoint": "/api/v1/diagnostics/ping",
                    "http_method": "POST",
                    "file_path": "src/diag.c",
                    "parameters": ["host"],
                    "auth_required": True,
                    "preconditions": ["valid admin session"],
                },
            )
        )
        store.upsert_node(
            _node(
                "attack-surface-status",
                NodeType.AttackSurface,
                cve_id=CVE_A,
                title="GET /api/v1/status",
                summary="Status endpoint reflecting build metadata.",
                properties={
                    "endpoint": "/api/v1/status",
                    "http_method": "GET",
                    "file_path": "src/status.c",
                    "parameters": ["format"],
                    "auth_required": False,
                    "preconditions": [],
                },
            )
        )
        store.upsert_node(
            _node(
                "code-context-diag",
                NodeType.CodeContext,
                cve_id=CVE_A,
                title="Patch diff for src/diag.c",
                summary="Replaces shell invocation with argv array execution.",
                source_url="https://example.com/patch/CVE-2024-1111.diff",
                source_type=SourceType.patch,
            )
        )
        store.upsert_node(
            _node(
                "code-context-detail-only",
                NodeType.CodeContext,
                cve_id=CVE_A,
                title="Vulnerable snippet in src/diag.c",
                summary="Shows unsanitized system() call.",
                source_type=SourceType.llm_distilled,
            )
        )
        store.upsert_node(
            _node(
                "exploit-pattern-nuclei",
                NodeType.ExploitPattern,
                cve_id=CVE_A,
                title="Nuclei template for diagnostics injection",
                summary="HTTP template posting host=127.0.0.1;id.",
                source_type=SourceType.nuclei,
            )
        )
        store.upsert_node(
            _node(
                "exploit-pattern-no-detail",
                NodeType.ExploitPattern,
                cve_id=CVE_A,
                title="Generic shell injection PoC notes",
                summary="High-level exploit notes without an attached detail row.",
                properties={"pattern_kind": "poc_notes"},
                source_type=SourceType.public_poc,
            )
        )
        store.upsert_node(
            _node(
                "component-api-diagnostics",
                NodeType.ComponentAPI,
                cve_id=CVE_A,
                title="Diagnostics API specification",
                summary="Diagnostics API accepts host and format fields.",
                source_type=SourceType.component_docs,
            )
        )

        store.upsert_detail(
            NodeDetail(
                node_id="attack-surface-ping",
                content_format="markdown",
                content=(
                    f"{DETAIL_SENTINEL_ATTACK}\n"
                    "POST /api/v1/diagnostics/ping HTTP/1.1\n"
                    "Host: target\n\nhost=127.0.0.1;id\n"
                ),
                source_urls=["https://example.com/advisory/CVE-2024-1111"],
                provenance={"source_kind": "advisory"},
            )
        )
        store.upsert_detail(
            NodeDetail(
                node_id="code-context-diag",
                content_format="diff",
                content=(
                    f"{DETAIL_SENTINEL_PATCH}\n"
                    + ("+ sanitized argument vector\n" * 100)
                ),
                source_urls=["https://example.com/patch/CVE-2024-1111.diff"],
                provenance={"source_kind": "patch"},
            )
        )
        store.upsert_detail(
            NodeDetail(
                node_id="code-context-detail-only",
                content_format="markdown",
                content="Vulnerable snippet:\n```c\nsystem(user_host);\n```\n",
                source_urls=["https://example.com/snippet"],
                provenance={"source_kind": "distilled"},
            )
        )
        store.upsert_detail(
            NodeDetail(
                node_id="exploit-pattern-nuclei",
                content_format="yaml",
                content=(
                    f"{DETAIL_SENTINEL_NUCLEI}\n"
                    "id: acme-diag-injection\n"
                    "info:\n  name: Acme Diagnostics Injection\n"
                    "http:\n  - method: POST\n    path:\n"
                    "      - '{{BaseURL}}/api/v1/diagnostics/ping'\n"
                ),
                source_urls=["https://example.com/nuclei/acme.yaml"],
                provenance={"source_kind": "nuclei"},
            )
        )
        store.upsert_detail(
            NodeDetail(
                node_id="component-api-diagnostics",
                content_format="markdown",
                content=f"{DETAIL_SENTINEL_API}\nComponent diagnostics API spec.\n",
                source_urls=["https://example.com/docs/diagnostics"],
                provenance={"source_kind": "docs"},
            )
        )
        store.upsert_node(_node(
            "product-acme-firmware",
            NodeType.Product,
            cve_id=CVE_A,
            title="Acme Firmware",
            summary="Firmware base image for Acme devices.",
            properties={"vendor": "Acme"},
        ))

        edges = [
            _edge(CVE_A, RelationType.AFFECTS, "product-acme-gateway"),
            _edge(CVE_A, RelationType.AFFECTS, "product-acme-firmware"),
            _edge(CVE_A, RelationType.HAS_WEAKNESS, "weakness-cwe78"),
            _edge(CVE_A, RelationType.EXPOSES, "attack-surface-ping"),
            _edge(CVE_A, RelationType.EXPOSES, "attack-surface-status"),
            _edge(CVE_A, RelationType.ROOT_CAUSE_IN, "code-context-diag"),
            _edge(CVE_A, RelationType.ROOT_CAUSE_IN, "code-context-detail-only"),
            _edge(CVE_A, RelationType.EXPLOITED_BY, "exploit-pattern-nuclei"),
            _edge(CVE_A, RelationType.EXPLOITED_BY, "exploit-pattern-no-detail"),
            _edge(CVE_A, RelationType.REQUIRES_API, "component-api-diagnostics"),
            _edge(
                "product-acme-gateway",
                RelationType.APPLIES_TO,
                "component-api-diagnostics",
                confidence=0.9,
            ),
            _edge(
                "exploit-pattern-nuclei",
                RelationType.TARGETS,
                "attack-surface-ping",
                source_type=SourceType.nuclei,
            ),
        ]
        for edge in edges:
            store.upsert_edge(edge)

        store.upsert_search_doc(
            CVESearchDoc(
                cve_id=CVE_A,
                identifiers="GHSA-aaaa-bbbb-cccc",
                product_terms="acme gateway diagnostics firmware",
                description_text=(
                    "Acme Gateway diagnostics ping endpoint command injection "
                    "host parameter shell command authenticated."
                ),
                surface_terms="/api/v1/diagnostics/ping host POST src/diag.c",
            )
        )

        # --- CVE B (separate subgraph + large detail nodes) -------------
        store.upsert_node(
            _node(
                CVE_B,
                NodeType.CVE,
                cve_id=CVE_B,
                title="Beta CMS Path Traversal",
                summary=(
                    "Beta CMS download endpoint allows unauthenticated path "
                    "traversal via the file parameter."
                ),
                properties={"aliases": [], "affected_versions": ["2.0"]},
                source_url="https://nvd.nist.gov/vuln/detail/CVE-2024-2222",
            )
        )
        store.upsert_node(
            _node(
                "beta-large-code-1",
                NodeType.CodeContext,
                cve_id=CVE_B,
                title="Beta CMS download handler",
                summary="Large detail context for budget testing.",
                source_type=SourceType.patch,
            )
        )
        store.upsert_node(
            _node(
                "beta-large-code-2",
                NodeType.CodeContext,
                cve_id=CVE_B,
                title="Beta CMS path normalizer",
                summary="Second large detail context for budget testing.",
                source_type=SourceType.patch,
            )
        )
        store.upsert_edge(
            _edge(CVE_B, RelationType.ROOT_CAUSE_IN, "beta-large-code-1")
        )
        store.upsert_edge(
            _edge(CVE_B, RelationType.ROOT_CAUSE_IN, "beta-large-code-2")
        )
        store.upsert_detail(
            NodeDetail(
                node_id="beta-large-code-1",
                content_format="text",
                content=("A" * 20000) + "LARGE_ONE_END",
                source_urls=["https://example.com/beta/patch-1"],
                provenance={"source_kind": "patch"},
            )
        )
        store.upsert_detail(
            NodeDetail(
                node_id="beta-large-code-2",
                content_format="text",
                content=("B" * 20000) + "LARGE_TWO_END",
                source_urls=["https://example.com/beta/patch-2"],
                provenance={"source_kind": "patch"},
            )
        )
        store.upsert_search_doc(
            CVESearchDoc(
                cve_id=CVE_B,
                identifiers="",
                product_terms="beta cms download",
                description_text=(
                    "Beta CMS unauthenticated path traversal in download "
                    "endpoint via file parameter."
                ),
                surface_terms="/download file GET",
            )
        )
    return db_path


@pytest.fixture()
def seeded_db(tmp_path: Path) -> Path:
    return _seed_db(tmp_path / "cve_kg.sqlite")


@pytest.fixture()
def mcp(seeded_db: Path):
    return create_mcp_server(seeded_db)


def _tool_fn(mcp, name: str):
    tool = asyncio.run(mcp.get_tool(name))
    assert tool is not None, f"tool {name!r} not found"
    return tool.fn


# ----------------------------------------------------------------------
# Tool surface and direct tool tests
# ----------------------------------------------------------------------
def test_exposes_exactly_three_tools(mcp) -> None:
    async def _names() -> list[str]:
        tools = await mcp.list_tools()
        return sorted(tool.name for tool in tools)

    assert asyncio.run(_names()) == [
        "get_cve_subgraph",
        "get_node_detail",
        "search_cve",
    ]


def test_search_cve_direct_and_top_k_clamp(seeded_db: Path) -> None:
    mcp = create_mcp_server(seeded_db)
    search = _tool_fn(mcp, "search_cve")

    result = search("acme gateway diagnostics ping command injection", top_k=5)
    assert result["query"] == "acme gateway diagnostics ping command injection"
    assert result["total_hits"] == len(result["hits"])
    assert result["total_hits"] >= 1
    assert result["hits"][0]["cve_id"] == CVE_A
    assert "error" not in result
    assert result["hits"][0]["node_counts"]["AttackSurface"] == 2

    exact = search("CVE-2024-2222", top_k=1)
    assert exact["hits"][0]["cve_id"] == CVE_B

    # top_k is clamped into [1, 10].
    high = search("acme gateway diagnostics", top_k=999)
    assert high["total_hits"] <= 10
    low = search("acme gateway diagnostics", top_k=-5)
    assert low["total_hits"] <= 10


def test_search_cve_uses_custom_retriever_factory(seeded_db: Path) -> None:
    class DummyRetriever:
        def __init__(self, store: KGStore) -> None:
            self.store = store

        def search(self, query: str, top_k: int = 5):
            from cve_kg.models import SearchHit

            return [
                SearchHit(
                    cve_id=CVE_A,
                    score=1.0,
                    title="dummy",
                    product="dummy",
                    summary=f"query={query};top_k={top_k}",
                    matched_via=["dummy"],
                    node_counts={},
                )
            ]

    mcp = create_mcp_server(seeded_db, retriever_factory=DummyRetriever)
    search = _tool_fn(mcp, "search_cve")
    result = search("anything", top_k=50)
    assert result["total_hits"] == 1
    assert result["hits"][0]["summary"] == "query=anything;top_k=10"


def test_get_cve_subgraph_groups_nodes_and_hides_detail_content(mcp) -> None:
    subgraph = _tool_fn(mcp, "get_cve_subgraph")
    result = subgraph(f"  {CVE_A.lower()}  ")

    assert result["found"] is True
    assert result["cve"]["cve_id"] == CVE_A
    assert result["cve"]["aliases"] == ["GHSA-aaaa-bbbb-cccc"]
    assert result["cve"]["affected_versions"] == ["1.0.0", "1.2.3"]
    assert result["cve"]["source_url"].endswith(CVE_A)

    assert [p["node_id"] for p in result["products"]] == [
        "product-acme-firmware",
        "product-acme-gateway",
    ] or {p["node_id"] for p in result["products"]} == {
        "product-acme-firmware",
        "product-acme-gateway",
    }
    assert result["products"][0]["properties"]
    assert {w["node_id"] for w in result["weaknesses"]} == {"weakness-cwe78"}
    assert {c["node_id"] for c in result["code_contexts"]} == {
        "code-context-diag",
        "code-context-detail-only",
    }
    assert {e["node_id"] for e in result["exploit_patterns"]} == {
        "exploit-pattern-nuclei",
        "exploit-pattern-no-detail",
    }
    assert {a["node_id"] for a in result["component_apis"]} == {
        "component-api-diagnostics"
    }

    surfaces = {s["node_id"]: s for s in result["attack_surfaces"]}
    ping = surfaces["attack-surface-ping"]
    assert ping["endpoint"] == "/api/v1/diagnostics/ping"
    assert ping["http_method"] == "POST"
    assert ping["file_path"] == "src/diag.c"
    assert ping["parameters"] == ["host"]
    assert ping["auth_required"] is True
    assert ping["preconditions"] == ["valid admin session"]
    assert ping["has_detail"] is True
    assert ping["detail_chars"] > 0

    assert surfaces["attack-surface-status"]["has_detail"] is False
    assert surfaces["attack-surface-status"]["detail_chars"] == 0

    for section in (
        "code_contexts",
        "exploit_patterns",
        "component_apis",
    ):
        for entry in result[section]:
            assert set(entry) == {
                "node_id",
                "node_type",
                "title",
                "summary",
                "source_type",
                "source_url",
                "has_detail",
                "detail_chars",
            }

    assert result["edges"]
    for edge in result["edges"]:
        assert set(edge) == {
            "source_id",
            "relation",
            "target_id",
            "source_type",
            "confidence",
        }
    assert any(
        e["source_id"] == CVE_A
        and e["relation"] == "EXPOSES"
        and e["target_id"] == "attack-surface-ping"
        for e in result["edges"]
    )

    # Raw detail content must never leak into the subgraph payload.
    serialized = json.dumps(result)
    for sentinel in (
        DETAIL_SENTINEL_ATTACK,
        DETAIL_SENTINEL_PATCH,
        DETAIL_SENTINEL_NUCLEI,
        DETAIL_SENTINEL_API,
    ):
        assert sentinel not in serialized
    assert "content" not in json.dumps(result)

    # Sibling CVE's large nodes must not be pulled into CVE A's subgraph.
    assert "beta-large-code-1" not in serialized


def test_get_cve_subgraph_missing_cve(mcp) -> None:
    subgraph = _tool_fn(mcp, "get_cve_subgraph")
    result = subgraph("CVE-2099-99999")
    assert result == {
        "found": False,
        "cve_id": "CVE-2099-99999",
        "error": "CVE not found in knowledge graph",
    }


def test_get_node_detail_single_string_and_list(mcp) -> None:
    details = _tool_fn(mcp, "get_node_detail")

    single = details("attack-surface-ping")
    assert len(single["items"]) == 1
    item = single["items"][0]
    assert item["node_id"] == "attack-surface-ping"
    assert item["has_detail"] is True
    assert item["node_type"] == "AttackSurface"
    assert item["content_format"] == "markdown"
    assert DETAIL_SENTINEL_ATTACK in item["content"]
    assert item["truncated"] is False
    assert item["total_chars"] == len(item["content"])
    assert item["source_urls"] == [
        "https://example.com/advisory/CVE-2024-1111"
    ]
    assert item["provenance"] == {"source_kind": "advisory"}
    assert item["summary"]
    assert single["missing_ids"] == []
    assert single["total_returned_chars"] == len(item["content"])

    batched = details(
        [
            "attack-surface-ping",
            "code-context-diag",
            "attack-surface-ping",
            "exploit-pattern-no-detail",
            "does-not-exist",
        ]
    )
    assert [i["node_id"] for i in batched["items"]] == [
        "attack-surface-ping",
        "code-context-diag",
        "exploit-pattern-no-detail",
    ]
    assert batched["missing_ids"] == ["does-not-exist"]
    assert batched["total_returned_chars"] == sum(
        len(i["content"]) for i in batched["items"]
    )

    fallback = batched["items"][2]
    assert fallback["has_detail"] is False
    assert fallback["content"] == ""
    assert fallback["total_chars"] == 0
    assert fallback["summary"] == (
        "High-level exploit notes without an attached detail row."
    )
    assert fallback["properties"] == {"pattern_kind": "poc_notes"}


def test_get_node_detail_per_node_truncation_and_clamping(mcp) -> None:
    details = _tool_fn(mcp, "get_node_detail")

    result = details("beta-large-code-1", max_chars_per_node=500)
    item = result["items"][0]
    assert len(item["content"]) == 500
    assert item["truncated"] is True
    assert item["total_chars"] == 20000 + len("LARGE_ONE_END")
    assert result["total_returned_chars"] == 500

    # Below 500 is clamped up to 500.
    clamped_low = details("beta-large-code-1", max_chars_per_node=10)
    assert len(clamped_low["items"][0]["content"]) == 500

    # Above 16000 is clamped down to 16000.
    clamped_high = details("beta-large-code-1", max_chars_per_node=99999)
    assert len(clamped_high["items"][0]["content"]) == 16000
    assert clamped_high["items"][0]["truncated"] is True
    assert clamped_high["total_returned_chars"] == 16000


def test_get_node_detail_batch_budget_and_six_id_cap(mcp) -> None:
    details = _tool_fn(mcp, "get_node_detail")

    result = details(
        ["beta-large-code-1", "beta-large-code-2"],
        max_chars_per_node=16000,
    )
    assert result["total_returned_chars"] == TOTAL_DETAIL_BUDGET == 24000
    first, second = result["items"]
    assert len(first["content"]) == 16000
    assert len(second["content"]) == 8000
    assert first["truncated"] is True
    assert second["truncated"] is True
    assert sum(len(i["content"]) for i in result["items"]) <= 24000
    assert second["total_chars"] == 20000 + len("LARGE_TWO_END")

    many = details(
        [
            "beta-large-code-1",
            "beta-large-code-2",
            "does-not-exist",
            "code-context-diag",
            "exploit-pattern-nuclei",
            "component-api-diagnostics",
            "attack-surface-ping",
        ],
        max_chars_per_node=500,
    )
    processed = [i["node_id"] for i in many["items"]] + many["missing_ids"]
    assert len(processed) == 6
    assert "attack-surface-ping" not in processed
    assert many["missing_ids"] == ["does-not-exist"]
    assert many["total_returned_chars"] <= 24000


def test_missing_database_returns_clean_errors(tmp_path: Path) -> None:
    missing_path = tmp_path / "does_not_exist.sqlite"
    mcp = create_mcp_server(missing_path)
    search = _tool_fn(mcp, "search_cve")
    subgraph = _tool_fn(mcp, "get_cve_subgraph")
    details = _tool_fn(mcp, "get_node_detail")

    search_result = search("anything")
    assert search_result["total_hits"] == 0
    assert search_result["hits"] == []
    assert "not found" in search_result["error"].lower()

    subgraph_result = subgraph("CVE-2024-1111")
    assert subgraph_result["found"] is False
    assert "not found" in subgraph_result["error"].lower()

    detail_result = details("attack-surface-ping")
    assert detail_result["items"] == []
    assert detail_result["missing_ids"] == []
    assert detail_result["total_returned_chars"] == 0
    assert "not found" in detail_result["error"].lower()

    # Opening a missing DB must not create the database file as a side effect.
    assert not missing_path.exists()


def test_thread_safety_parallel_concurrent_calls(seeded_db: Path) -> None:
    mcp = create_mcp_server(seeded_db)
    search = _tool_fn(mcp, "search_cve")
    subgraph = _tool_fn(mcp, "get_cve_subgraph")
    details = _tool_fn(mcp, "get_node_detail")

    from concurrent.futures import ThreadPoolExecutor

    def call(i: int) -> bool:
        if i % 3 == 0:
            res = search("acme gateway diagnostics")
            return res["total_hits"] >= 1
        if i % 3 == 1:
            res = subgraph(CVE_A)
            return res["found"] is True
        res = details("attack-surface-ping")
        return DETAIL_SENTINEL_ATTACK in res["items"][0]["content"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(call, range(24)))
    assert all(results)


# ----------------------------------------------------------------------
# MCP protocol round-trip (in-memory) and live Streamable HTTP test
# ----------------------------------------------------------------------
def test_mcp_protocol_roundtrip_in_memory(seeded_db: Path) -> None:
    mcp = create_mcp_server(seeded_db)

    async def _run() -> None:
        async with Client(mcp) as client:
            tools = await client.list_tools()
            assert sorted(t.name for t in tools) == [
                "get_cve_subgraph",
                "get_node_detail",
                "search_cve",
            ]
            assert mcp.instructions
            assert "search_cve" in mcp.instructions
            assert "get_cve_subgraph" in mcp.instructions
            assert "get_node_detail" in mcp.instructions

            search_res = await client.call_tool(
                "search_cve",
                {
                    "query": "acme gateway diagnostics ping injection",
                    "top_k": 3,
                },
            )
            search_data = search_res.structured_content or search_res.data
            assert search_data["hits"][0]["cve_id"] == CVE_A

            subgraph_res = await client.call_tool(
                "get_cve_subgraph", {"cve_id": CVE_A.lower()}
            )
            subgraph_data = subgraph_res.structured_content or subgraph_res.data
            assert subgraph_data["found"] is True
            assert subgraph_data["attack_surfaces"]

            detail_res = await client.call_tool(
                "get_node_detail",
                {
                    "node_ids": ["attack-surface-ping", "exploit-pattern-no-detail"],
                    "max_chars_per_node": 1000,
                },
            )
            detail_data = detail_res.structured_content or detail_res.data
            assert len(detail_data["items"]) == 2
            assert detail_data["items"][1]["has_detail"] is False

            missing_res = await client.call_tool(
                "get_cve_subgraph", {"cve_id": "CVE-2000-0000"}
            )
            missing_data = missing_res.structured_content or missing_res.data
            assert missing_data["found"] is False

    asyncio.run(_run())


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_live_streamable_http_health_and_tools(seeded_db: Path) -> None:
    port = _free_port()
    proc = subprocess.Popen(
        [
            sys.executable,
            str(RUN_SERVER_SCRIPT),
            "--db-path",
            str(seeded_db),
            "--transport",
            "streamable-http",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--path",
            "/mcp",
        ],
        cwd=str(PROJECT_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    health_url = f"http://127.0.0.1:{port}/health"
    mcp_url = f"http://127.0.0.1:{port}/mcp"
    try:
        health_payload = None
        deadline = time.time() + 20.0
        while time.time() < deadline:
            if proc.poll() is not None:
                output = proc.stdout.read() if proc.stdout else ""
                pytest.fail(f"server exited early ({proc.returncode}): {output}")
            try:
                with urllib.request.urlopen(health_url, timeout=1.0) as resp:
                    if resp.status == 200:
                        health_payload = json.loads(resp.read().decode("utf-8"))
                        break
            except Exception:
                time.sleep(0.15)
        assert health_payload is not None, "server did not become healthy"
        assert health_payload == {
            "status": "ok",
            "db_exists": True,
            "cve_count": 2,
        }

        async def _call_tools() -> None:
            async with Client(mcp_url) as client:
                tools = await client.list_tools()
                assert sorted(t.name for t in tools) == [
                    "get_cve_subgraph",
                    "get_node_detail",
                    "search_cve",
                ]
                search_res = await client.call_tool(
                    "search_cve", {"query": "CVE-2024-1111", "top_k": 1}
                )
                search_data = search_res.structured_content or search_res.data
                assert search_data["hits"][0]["cve_id"] == CVE_A

                subgraph_res = await client.call_tool(
                    "get_cve_subgraph", {"cve_id": CVE_A}
                )
                subgraph_data = subgraph_res.structured_content or subgraph_res.data
                assert subgraph_data["found"] is True
                assert {p["node_id"] for p in subgraph_data["products"]} == {
                    "product-acme-gateway",
                    "product-acme-firmware",
                }

                detail_res = await client.call_tool(
                    "get_node_detail",
                    {
                        "node_ids": "code-context-diag",
                        "max_chars_per_node": 500,
                    },
                )
                detail_data = detail_res.structured_content or detail_res.data
                assert detail_data["items"][0]["truncated"] is True
                assert len(detail_data["items"][0]["content"]) == 500
                assert DETAIL_SENTINEL_PATCH in detail_data["items"][0]["content"]

        asyncio.run(_call_tools())
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
        if proc.stdout is not None:
            proc.stdout.close()


def test_live_health_reports_missing_database(tmp_path: Path) -> None:
    missing_db = tmp_path / "missing.sqlite"
    port = _free_port()
    proc = subprocess.Popen(
        [
            sys.executable,
            str(RUN_SERVER_SCRIPT),
            "--db-path",
            str(missing_db),
            "--transport",
            "streamable-http",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=str(PROJECT_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        health_payload = None
        deadline = time.time() + 20.0
        while time.time() < deadline:
            if proc.poll() is not None:
                output = proc.stdout.read() if proc.stdout else ""
                pytest.fail(f"server exited early ({proc.returncode}): {output}")
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/health", timeout=1.0
                ) as resp:
                    if resp.status == 200:
                        health_payload = json.loads(resp.read().decode("utf-8"))
                        break
            except Exception:
                time.sleep(0.15)
        assert health_payload == {
            "status": "ok",
            "db_exists": False,
            "cve_count": 0,
        }
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
        if proc.stdout is not None:
            proc.stdout.close()
