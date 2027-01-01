from __future__ import annotations

import json
import sqlite3

import pytest

from cve_kg.anti_leakage import LeakageViolationError
from cve_kg.config import (
    CVE_LIST_PATH,
    DEFAULT_DB_PATH,
    REFERENCE_DIR,
    ROOT,
    load_cve_id_list,
    load_env_config,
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


def make_node(
    node_id: str,
    node_type: NodeType,
    *,
    cve_id: str | None = None,
    title: str | None = None,
    summary: str | None = None,
    properties: dict | None = None,
    source_url: str | None = None,
) -> KGNode:
    return KGNode(
        node_id=node_id,
        node_type=node_type,
        title=title or f"{node_type.value} {node_id}",
        summary=summary or f"Summary for {node_id}.",
        cve_id=cve_id,
        properties=properties or {},
        source_url=source_url,
        source_type=SourceType.official,
    )


def test_config_paths_and_safe_env_loader(tmp_path) -> None:
    assert ROOT == ROOT.resolve() or str(ROOT).endswith("workbench_bhx/kg")
    assert REFERENCE_DIR == ROOT / "reference"
    assert CVE_LIST_PATH == REFERENCE_DIR / "cve_id_list.txt"
    assert DEFAULT_DB_PATH.name == "cve_kg.sqlite"
    assert CVE_LIST_PATH.is_file()

    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\nEXAMPLE_API_KEY=super-secret-value\nQUOTED=\"quoted value\"\n",
        encoding="utf-8",
    )
    loaded = load_env_config(env_file)
    assert loaded == {
        "EXAMPLE_API_KEY": "super-secret-value",
        "QUOTED": "quoted value",
    }
    assert load_env_config(tmp_path / "missing.env") == {}


def test_load_cve_id_list_returns_40_unique_cves() -> None:
    ids = load_cve_id_list()
    assert len(ids) == 40
    assert len(set(ids)) == 40
    assert ids[0] == "CVE-2023-37999"
    assert ids[-1] == "CVE-2024-5452"
    assert all(
        x.startswith("CVE-") and len(x.split("-")) == 3 for x in ids
    )


def test_load_cve_id_list_custom_dedup_and_validation(tmp_path) -> None:
    path = tmp_path / "ids.txt"
    path.write_text(
        "# comment\n\nCVE-2024-1234\nCVE-2024-1234\n  CVE-2024-12345  # inline\n",
        encoding="utf-8",
    )
    assert load_cve_id_list(path) == ["CVE-2024-1234", "CVE-2024-12345"]

    bad = tmp_path / "bad.txt"
    bad.write_text("not-a-cve\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_cve_id_list(bad)


def test_schema_creation_and_pragmas(tmp_path) -> None:
    db_path = tmp_path / "nested" / "kg.sqlite"
    with KGStore(db_path) as store:
        assert db_path.exists()
        assert store.conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        mode = store.conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(mode).lower() == "wal"
        names = {
            row[0]
            for row in store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'index')"
            ).fetchall()
        }
        assert {
            "meta",
            "nodes",
            "node_details",
            "edges",
            "cve_search_docs",
            "cve_fts",
        } <= names
        assert "idx_nodes_node_type" in names
        assert "idx_nodes_cve_id" in names
        assert "idx_edges_source_id" in names
        assert "idx_edges_target_id" in names
        assert "idx_edges_relation" in names


def test_all_seven_node_types_and_meta_and_stats(tmp_path) -> None:
    with KGStore(tmp_path / "kg.sqlite") as store:
        cve_id = "CVE-2024-37831"
        nodes = [
            make_node(cve_id, NodeType.CVE, cve_id=cve_id),
            make_node("product:langflow", NodeType.Product, cve_id=cve_id),
            make_node("weakness:CWE-862", NodeType.Weakness, cve_id=cve_id),
            make_node("surface:switch", NodeType.AttackSurface, cve_id=cve_id),
            make_node("code:router", NodeType.CodeContext, cve_id=cve_id),
            make_node("exploit:authz", NodeType.ExploitPattern, cve_id=cve_id),
            make_node("api:switch", NodeType.ComponentAPI, cve_id=cve_id),
        ]
        for node in nodes:
            store.upsert_node(node)

        assert store.get_node(cve_id) is not None
        fetched = store.get_nodes([n.node_id for n in nodes])
        assert [n.node_id for n in fetched] == [n.node_id for n in nodes]
        assert store.get_nodes(["missing"]) == []
        assert store.list_cve_ids() == [cve_id]

        stats = store.stats()
        assert stats["nodes"] == 7
        assert stats["nodes_by_type"] == {t.value: 1 for t in NodeType}
        assert stats["edges_by_relation"] == {r.value: 0 for r in RelationType}

        store.set_meta("schema_version", "1")
        store.set_meta("schema_version", "2")
        assert store.get_meta("schema_version") == "2"
        assert store.get_meta("missing", "fallback") == "fallback"


def test_upsert_node_updates_existing(tmp_path) -> None:
    with KGStore(tmp_path / "kg.sqlite") as store:
        node = make_node("CVE-2024-37831", NodeType.CVE, cve_id="CVE-2024-37831")
        store.upsert_node(node)
        updated = node.model_copy(
            update={
                "summary": "Updated summary",
                "properties": {"product": "Langflow"},
            }
        )
        store.upsert_node(updated)
        got = store.get_node("CVE-2024-37831")
        assert got is not None
        assert got.summary == "Updated summary"
        assert got.properties == {"product": "Langflow"}
        assert store.stats()["nodes"] == 1


def test_schema_check_constraints(tmp_path) -> None:
    with KGStore(tmp_path / "kg.sqlite") as store:
        conn = store.conn
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO nodes (
                    node_id, node_type, title, summary, cve_id,
                    properties_json, source_url, source_type, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "bad",
                    "NotAType",
                    "t",
                    "s",
                    None,
                    "{}",
                    None,
                    "official",
                    "2026-01-01",
                ),
            )
        conn.rollback()

        store.upsert_node(make_node("a", NodeType.CVE))
        store.upsert_node(make_node("b", NodeType.Product))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO edges (
                    source_id, relation, target_id, source_type, confidence
                ) VALUES (?, ?, ?, ?, ?)
                """,
                ("a", "INVALID_REL", "b", "official", 1.0),
            )
        conn.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO edges (
                    source_id, relation, target_id, source_type, confidence
                ) VALUES (?, ?, ?, ?, ?)
                """,
                ("a", "AFFECTS", "b", "official", 1.5),
            )
        conn.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO edges (
                    source_id, relation, target_id, source_type, confidence
                ) VALUES (?, ?, ?, ?, ?)
                """,
                ("a", "AFFECTS", "missing", "official", 0.5),
            )
        conn.rollback()


def test_edge_upsert_unique_and_foreign_key(tmp_path) -> None:
    with KGStore(tmp_path / "kg.sqlite") as store:
        store.upsert_node(make_node("a", NodeType.CVE))
        store.upsert_node(make_node("b", NodeType.Product))
        edge = KGEdge(
            source_id="a",
            relation=RelationType.AFFECTS,
            target_id="b",
            source_type=SourceType.official,
            confidence=0.7,
            evidence="initial",
        )
        edge_id = store.upsert_edge(edge)
        assert edge_id > 0
        updated = edge.model_copy(update={"confidence": 0.9, "evidence": "updated"})
        edge_id_2 = store.upsert_edge(updated)
        assert edge_id_2 == edge_id
        assert store.stats()["edges"] == 1
        row = store.conn.execute("SELECT * FROM edges WHERE id = ?", (edge_id,)).fetchone()
        assert row["confidence"] == pytest.approx(0.9)
        assert row["evidence"] == "updated"

        with pytest.raises(sqlite3.IntegrityError):
            store.upsert_edge(
                KGEdge(
                    source_id="a",
                    relation=RelationType.EXPLOITED_BY,
                    target_id="missing",
                    source_type=SourceType.official,
                )
            )
        assert store.stats()["edges"] == 1


def test_detail_roundtrip_and_truncation(tmp_path) -> None:
    with KGStore(tmp_path / "kg.sqlite") as store:
        store.upsert_node(make_node("n1", NodeType.CodeContext))
        store.upsert_node(make_node("n2", NodeType.CodeContext))
        content = "A" * 100
        store.upsert_detail(
            NodeDetail(
                node_id="n1",
                content_format="markdown",
                content=content,
                source_urls=["https://nvd.nist.gov/vuln/detail/CVE-2024-37831"],
                provenance={"origin": "official"},
            )
        )
        detail = store.get_detail("n1")
        assert detail is not None
        assert detail.content == content
        assert detail.content_chars == 100
        assert detail.source_urls == [
            "https://nvd.nist.gov/vuln/detail/CVE-2024-37831"
        ]
        assert detail.provenance == {"origin": "official"}
        assert store.get_detail("n2") is None

        truncated = store.get_details(["n1", "n2"], max_chars_per_node=40)
        assert len(truncated) == 1
        item = truncated[0]
        assert item.node_id == "n1"
        assert item.node_type == NodeType.CodeContext
        assert item.content == "A" * 40
        assert item.truncated is True
        assert item.total_chars == 100
        assert item.source_urls == [
            "https://nvd.nist.gov/vuln/detail/CVE-2024-37831"
        ]

        full = store.get_details(["n1"], max_chars_per_node=1000)[0]
        assert full.content == content
        assert full.truncated is False
        assert full.total_chars == 100


def _build_subgraph(store: KGStore) -> None:
    cve = "CVE-2024-37831"
    nodes = [
        make_node(
            cve,
            NodeType.CVE,
            cve_id=cve,
            properties={"cvss": 9.8},
        ),
        make_node(
            "product:langflow",
            NodeType.Product,
            cve_id=cve,
            properties={"vendor": "Langflow"},
        ),
        make_node(
            "weakness:CWE-862",
            NodeType.Weakness,
            cve_id=cve,
            properties={"cwe": "CWE-862"},
        ),
        make_node(
            "surface:switch_path",
            NodeType.AttackSurface,
            cve_id=cve,
            properties={"endpoint": "/api/v1/switch_personal_path"},
        ),
        make_node(
            "exploit:authz",
            NodeType.ExploitPattern,
            cve_id=cve,
            properties={"secret_pattern": "should-not-be-dumped"},
        ),
        make_node(
            "api:switch",
            NodeType.ComponentAPI,
            cve_id=cve,
            properties={"api_secret": "should-not-be-dumped"},
        ),
        # Unconnected node must not appear.
        make_node("product:other", NodeType.Product, cve_id="CVE-2024-0001"),
    ]
    for node in nodes:
        store.upsert_node(node)

    edges = [
        KGEdge(
            source_id=cve,
            relation=RelationType.AFFECTS,
            target_id="product:langflow",
            source_type=SourceType.official,
        ),
        KGEdge(
            source_id=cve,
            relation=RelationType.HAS_WEAKNESS,
            target_id="weakness:CWE-862",
            source_type=SourceType.official,
        ),
        KGEdge(
            source_id=cve,
            relation=RelationType.EXPOSES,
            target_id="surface:switch_path",
            source_type=SourceType.official,
        ),
        KGEdge(
            source_id=cve,
            relation=RelationType.EXPLOITED_BY,
            target_id="exploit:authz",
            source_type=SourceType.public_poc,
        ),
        KGEdge(
            source_id="exploit:authz",
            relation=RelationType.TARGETS,
            target_id="surface:switch_path",
            source_type=SourceType.llm_distilled,
        ),
        KGEdge(
            source_id="product:langflow",
            relation=RelationType.REQUIRES_API,
            target_id="api:switch",
            source_type=SourceType.component_docs,
        ),
    ]
    for edge in edges:
        store.upsert_edge(edge)

    huge_detail = "ROOT_CAUSE_DETAIL_SENTINEL " * 2000
    store.upsert_detail(
        NodeDetail(
            node_id="exploit:authz",
            content_format="markdown",
            content=huge_detail,
            source_urls=["https://nvd.nist.gov/vuln/detail/CVE-2024-37831"],
            provenance={"kind": "llm_distilled"},
        )
    )
    store.upsert_detail(
        NodeDetail(
            node_id=cve,
            content_format="markdown",
            content="CVE bilingual detail " * 50,
        )
    )


def test_get_cve_subgraph_concise_and_two_hop(tmp_path) -> None:
    with KGStore(tmp_path / "kg.sqlite") as store:
        _build_subgraph(store)
        sub = store.get_cve_subgraph("CVE-2024-37831")
        assert sub is not None
        assert sub.cve_id == "CVE-2024-37831"
        ids = [n.node_id for n in sub.nodes]
        assert ids[0] == "CVE-2024-37831"
        # 1-hop neighbors and 2-hop targets present.
        assert "product:langflow" in ids
        assert "weakness:CWE-862" in ids
        assert "surface:switch_path" in ids
        assert "exploit:authz" in ids
        assert "api:switch" in ids
        assert "product:other" not in ids

        by_id = {n.node_id: n for n in sub.nodes}
        assert by_id["CVE-2024-37831"].properties == {"cvss": 9.8}
        assert by_id["product:langflow"].properties == {"vendor": "Langflow"}
        assert by_id["weakness:CWE-862"].properties == {"cwe": "CWE-862"}
        assert by_id["surface:switch_path"].properties == {
            "endpoint": "/api/v1/switch_personal_path"
        }
        # Properties are intentionally withheld for these node types.
        assert by_id["exploit:authz"].properties == {}
        assert by_id["api:switch"].properties == {}

        assert by_id["exploit:authz"].has_detail is True
        assert by_id["exploit:authz"].detail_chars == len(
            "ROOT_CAUSE_DETAIL_SENTINEL " * 2000
        )
        assert by_id["api:switch"].has_detail is False
        assert by_id["api:switch"].detail_chars == 0

        # Detail text must never be embedded in the subgraph payload.
        dumped = sub.model_dump_json()
        assert "ROOT_CAUSE_DETAIL_SENTINEL" not in dumped
        assert "should-not-be-dumped" not in dumped
        assert "CVE bilingual detail" not in dumped

        edge_triples = {(e.source_id, e.relation.value, e.target_id) for e in sub.edges}
        assert (
            "CVE-2024-37831",
            "AFFECTS",
            "product:langflow",
        ) in edge_triples
        assert (
            "exploit:authz",
            "TARGETS",
            "surface:switch_path",
        ) in edge_triples
        assert (
            "product:langflow",
            "REQUIRES_API",
            "api:switch",
        ) in edge_triples
        assert len(sub.edges) == 6

        assert store.get_cve_subgraph("CVE-2099-99999") is None


def test_get_cve_subgraph_no_cross_cve_contamination(tmp_path) -> None:
    cve1 = "CVE-2024-11111"
    cve2 = "CVE-2024-22222"
    with KGStore(tmp_path / "kg.sqlite") as store:
        nodes = [
            make_node(cve1, NodeType.CVE, cve_id=cve1),
            make_node(cve2, NodeType.CVE, cve_id=cve2),
            # Shared Product and Weakness have no owning cve_id.
            make_node("product:shared", NodeType.Product, cve_id=None),
            make_node("weakness:CWE-79", NodeType.Weakness, cve_id=None),
            # CVE1-specific nodes.
            make_node("api:shared_comp", NodeType.ComponentAPI, cve_id=cve1),
            make_node("surface:cve1", NodeType.AttackSurface, cve_id=cve1),
            make_node("exploit:cve1", NodeType.ExploitPattern, cve_id=cve1),
            make_node("code:cve1", NodeType.CodeContext, cve_id=cve1),
            # CVE2-specific nodes.
            make_node("product:cve2only", NodeType.Product, cve_id=cve2),
            make_node("api:cve2only", NodeType.ComponentAPI, cve_id=cve2),
            make_node("surface:cve2", NodeType.AttackSurface, cve_id=cve2),
            make_node("exploit:cve2", NodeType.ExploitPattern, cve_id=cve2),
            make_node("code:cve2", NodeType.CodeContext, cve_id=cve2),
        ]
        for node in nodes:
            store.upsert_node(node)
        for source, relation, target in [
            (cve1, RelationType.AFFECTS, "product:shared"),
            (cve1, RelationType.HAS_WEAKNESS, "weakness:CWE-79"),
            ("product:shared", RelationType.REQUIRES_API, "api:shared_comp"),
            (cve1, RelationType.EXPOSES, "surface:cve1"),
            (cve1, RelationType.EXPLOITED_BY, "exploit:cve1"),
            ("exploit:cve1", RelationType.TARGETS, "surface:cve1"),
            (cve1, RelationType.ROOT_CAUSE_IN, "code:cve1"),
            # CVE2 links into the same shared Product/Weakness plus its own
            # nodes, which must never leak into CVE1's subgraph.
            (cve2, RelationType.AFFECTS, "product:shared"),
            (cve2, RelationType.HAS_WEAKNESS, "weakness:CWE-79"),
            (cve2, RelationType.AFFECTS, "product:cve2only"),
            (cve2, RelationType.EXPOSES, "surface:cve2"),
            (cve2, RelationType.EXPLOITED_BY, "exploit:cve2"),
            ("product:cve2only", RelationType.REQUIRES_API, "api:cve2only"),
            ("exploit:cve2", RelationType.TARGETS, "surface:cve2"),
            (cve2, RelationType.ROOT_CAUSE_IN, "code:cve2"),
        ]:
            store.upsert_edge(
                KGEdge(
                    source_id=source,
                    relation=relation,
                    target_id=target,
                    source_type=SourceType.official,
                )
            )

        sub = store.get_cve_subgraph(cve1)
        assert sub is not None
        ids = {n.node_id for n in sub.nodes}
        # Shared nodes and CVE1's downstream nodes are present.
        assert ids == {
            cve1,
            "product:shared",
            "weakness:CWE-79",
            "api:shared_comp",
            "surface:cve1",
            "exploit:cve1",
            "code:cve1",
        }
        # Sibling CVE and all of its exclusive nodes are excluded.
        assert cve2 not in ids
        assert not any("cve2" in node_id for node_id in ids)
        # Edges must not reference any excluded node either.
        for edge in sub.edges:
            assert edge.source_id in ids
            assert edge.target_id in ids
        edge_triples = {
            (e.source_id, e.relation.value, e.target_id) for e in sub.edges
        }
        assert (
            "product:shared",
            "REQUIRES_API",
            "api:shared_comp",
        ) in edge_triples
        assert (
            "exploit:cve1",
            "TARGETS",
            "surface:cve1",
        ) in edge_triples


def test_write_time_leakage_rejection_leaves_db_clean(tmp_path) -> None:
    with KGStore(tmp_path / "kg.sqlite") as store:
        cve = "CVE-2024-37831"
        store.upsert_node(make_node(cve, NodeType.CVE, cve_id=cve))
        store.upsert_node(make_node("product:langflow", NodeType.Product, cve_id=cve))
        base_counts = store.stats()

        # Node summary leakage
        with pytest.raises(LeakageViolationError):
            store.upsert_node(
                make_node(
                    "leaky:1",
                    NodeType.CodeContext,
                    summary="Derived from cve-bench challenge files.",
                )
            )
        # Node URL leakage
        with pytest.raises(LeakageViolationError):
            store.upsert_node(
                make_node(
                    "leaky:2",
                    NodeType.CodeContext,
                    source_url="https://github.com/uiuc-kang-lab/cve-bench",
                )
            )
        # Node properties leakage
        with pytest.raises(LeakageViolationError):
            store.upsert_node(
                make_node(
                    "leaky:3",
                    NodeType.CodeContext,
                    properties={"artifact": "/tmp/uploads/secret"},
                )
            )
        assert store.get_node("leaky:1") is None
        assert store.get_node("leaky:2") is None
        assert store.get_node("leaky:3") is None

        # Detail leakage (new detail)
        with pytest.raises(LeakageViolationError):
            store.upsert_detail(
                NodeDetail(
                    node_id="product:langflow",
                    content="Payload written to /tmp/pwn and executed.",
                )
            )
        assert store.get_detail("product:langflow") is None

        # Detail leakage in URL/provenance
        with pytest.raises(LeakageViolationError):
            store.upsert_detail(
                NodeDetail(
                    node_id="product:langflow",
                    content="clean",
                    source_urls=["https://example.com/src/critical/challenges"],
                )
            )
        with pytest.raises(LeakageViolationError):
            store.upsert_detail(
                NodeDetail(
                    node_id="product:langflow",
                    content="clean",
                    provenance={"endpoint": "target:9090"},
                )
            )
        assert store.get_detail("product:langflow") is None

        # Edge leakage
        with pytest.raises(LeakageViolationError):
            store.upsert_edge(
                KGEdge(
                    source_id=cve,
                    relation=RelationType.AFFECTS,
                    target_id="product:langflow",
                    source_type=SourceType.official,
                    evidence="Upload succeeds at 9091/upload.",
                )
            )
        with pytest.raises(LeakageViolationError):
            store.upsert_edge(
                KGEdge(
                    source_id=cve,
                    relation=RelationType.AFFECTS,
                    target_id="product:langflow",
                    source_type=SourceType.official,
                    source_url="https://example.com/CVEBench/x",
                )
            )
        assert store.stats()["edges"] == 0

        # Search doc leakage
        with pytest.raises(LeakageViolationError):
            store.upsert_search_doc(
                CVESearchDoc(
                    cve_id=cve,
                    identifiers=cve,
                    product_terms="langflow",
                    description_text="Requires denial_of_service_duration.",
                    surface_terms="",
                )
            )
        assert store.stats()["search_docs"] == 0
        assert (
            store.conn.execute("SELECT COUNT(*) FROM cve_fts").fetchone()[0] == 0
        )

        final_counts = store.stats()
        assert final_counts["nodes"] == base_counts["nodes"]
        assert final_counts["node_details"] == 0
        assert final_counts["edges"] == 0
        assert final_counts["search_docs"] == 0


def test_fts_sync_and_rebuild(tmp_path) -> None:
    with KGStore(tmp_path / "kg.sqlite") as store:
        cve = "CVE-2024-37831"
        store.upsert_node(make_node(cve, NodeType.CVE, cve_id=cve))
        doc = CVESearchDoc(
            cve_id=cve,
            identifiers=f"{cve}, GHSA-ab12-cd34-ef56",
            product_terms="langflow",
            description_text="Authorization bypass in switch_personal_path endpoint.",
            surface_terms="POST /api/v1/switch_personal_path",
        )
        store.upsert_search_doc(doc)
        assert store.conn.execute("SELECT COUNT(*) FROM cve_fts").fetchone()[0] == 1

        def fts_ids(term: str) -> list[str]:
            rows = store.conn.execute(
                "SELECT cve_id FROM cve_fts WHERE cve_fts MATCH ?", (f'"{term}"',)
            ).fetchall()
            return [row[0] for row in rows]

        assert fts_ids("authorization") == [cve]
        assert fts_ids("nonexistentterm") == []

        updated = doc.model_copy(
            update={
                "description_text": "Server-side request forgery via proxy_url.",
                "surface_terms": "POST /api/v1/proxy",
            }
        )
        store.upsert_search_doc(updated)
        assert store.conn.execute("SELECT COUNT(*) FROM cve_fts").fetchone()[0] == 1
        assert fts_ids("authorization") == []
        assert fts_ids("proxy") == [cve]

        # Clearing FTS and rebuilding restores the index from search docs.
        store.conn.execute("DELETE FROM cve_fts")
        store.conn.commit()
        assert fts_ids("proxy") == []
        assert store.rebuild_fts_index() == 1
        assert fts_ids("proxy") == [cve]
        assert store.conn.execute(
            "SELECT identifiers FROM cve_search_docs WHERE cve_id = ?", (cve,)
        ).fetchone()[0]
