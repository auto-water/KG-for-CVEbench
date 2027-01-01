"""Single-file SQLite dual-layer knowledge-graph store."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Iterable, Sequence

from . import anti_leakage
from .models import (
    CVESearchDoc,
    KGEdge,
    KGNode,
    NodeDetail,
    NodeDetailItem,
    NodeType,
    RelationType,
    SourceType,
    SubgraphNodeSummary,
    SubgraphResponse,
)

_NODE_TYPES_SQL = ", ".join(f"'{t.value}'" for t in NodeType)
_RELATIONS_SQL = ", ".join(f"'{r.value}'" for r in RelationType)
_SOURCE_TYPES_SQL = ", ".join(f"'{s.value}'" for s in SourceType)

_SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    node_id TEXT PRIMARY KEY,
    node_type TEXT NOT NULL CHECK (node_type IN ({_NODE_TYPES_SQL})),
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    cve_id TEXT,
    properties_json TEXT NOT NULL,
    source_url TEXT,
    source_type TEXT NOT NULL CHECK (source_type IN ({_SOURCE_TYPES_SQL})),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nodes_node_type ON nodes(node_type);
CREATE INDEX IF NOT EXISTS idx_nodes_cve_id ON nodes(cve_id);

CREATE TABLE IF NOT EXISTS node_details (
    node_id TEXT PRIMARY KEY REFERENCES nodes(node_id) ON DELETE CASCADE,
    content_format TEXT NOT NULL,
    content TEXT NOT NULL,
    content_chars INTEGER NOT NULL,
    source_urls_json TEXT NOT NULL,
    provenance_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id TEXT NOT NULL REFERENCES nodes(node_id) ON DELETE CASCADE,
    relation TEXT NOT NULL CHECK (relation IN ({_RELATIONS_SQL})),
    target_id TEXT NOT NULL REFERENCES nodes(node_id) ON DELETE CASCADE,
    source_url TEXT,
    source_type TEXT NOT NULL CHECK (source_type IN ({_SOURCE_TYPES_SQL})),
    confidence REAL NOT NULL DEFAULT 1.0
        CHECK (confidence >= 0.0 AND confidence <= 1.0),
    evidence TEXT,
    UNIQUE(source_id, relation, target_id)
);

CREATE INDEX IF NOT EXISTS idx_edges_source_id ON edges(source_id);
CREATE INDEX IF NOT EXISTS idx_edges_target_id ON edges(target_id);
CREATE INDEX IF NOT EXISTS idx_edges_relation ON edges(relation);

CREATE TABLE IF NOT EXISTS cve_search_docs (
    cve_id TEXT PRIMARY KEY REFERENCES nodes(node_id) ON DELETE CASCADE,
    identifiers TEXT NOT NULL,
    product_terms TEXT NOT NULL,
    description_text TEXT NOT NULL,
    surface_terms TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS cve_fts USING fts5(
    cve_id UNINDEXED,
    identifiers,
    product_terms,
    description_text,
    surface_terms,
    tokenize='unicode61'
);
"""

# Node types whose structured properties are included in subgraph summaries.
_SUBGRAPH_PROPERTY_TYPES = {
    NodeType.CVE,
    NodeType.Product,
    NodeType.Weakness,
    NodeType.AttackSurface,
}

_DETAIL_SUMMARY_MAX_CHARS = 600


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def _json_load_dict(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except Exception:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _json_load_list(raw: str | None) -> list[Any]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except Exception:
        return []
    return parsed if isinstance(parsed, list) else []


def _concise_summary(text: str, max_chars: int = _DETAIL_SUMMARY_MAX_CHARS) -> str:
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 3].rstrip() + "..."


class KGStore:
    """SQLite-backed knowledge graph with anti-leakage write enforcement."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(_SCHEMA_SQL)
        self._conn.commit()

    # ------------------------------------------------------------------
    # Connection lifecycle
    # ------------------------------------------------------------------
    @property
    def conn(self) -> sqlite3.Connection:
        return self._conn

    def close(self) -> None:
        try:
            self._conn.commit()
        finally:
            self._conn.close()

    def __enter__(self) -> "KGStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            try:
                self._conn.rollback()
            except Exception:
                pass
        self.close()

    # ------------------------------------------------------------------
    # Write-time anti-leakage validation
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_node(node: KGNode) -> None:
        anti_leakage.assert_clean_text(node.title, "node.title")
        anti_leakage.assert_clean_text(node.summary, "node.summary")
        anti_leakage.assert_clean_text(
            _json_dumps(node.properties), "node.properties_json"
        )
        if node.source_url:
            anti_leakage.assert_clean_url(node.source_url, "node.source_url")

    @staticmethod
    def _validate_detail(detail: NodeDetail) -> None:
        anti_leakage.assert_clean_text(detail.content, "detail.content")
        anti_leakage.assert_clean_text(
            _json_dumps(detail.provenance), "detail.provenance_json"
        )
        for idx, url in enumerate(detail.source_urls):
            anti_leakage.assert_clean_url(url, f"detail.source_urls_json[{idx}]")

    @staticmethod
    def _validate_edge(edge: KGEdge) -> None:
        if edge.source_url:
            anti_leakage.assert_clean_url(edge.source_url, "edge.source_url")
        if edge.evidence is not None:
            anti_leakage.assert_clean_text(edge.evidence, "edge.evidence")

    @staticmethod
    def _validate_search_doc(doc: CVESearchDoc) -> None:
        anti_leakage.assert_clean_text(doc.identifiers, "search_doc.identifiers")
        anti_leakage.assert_clean_text(doc.product_terms, "search_doc.product_terms")
        anti_leakage.assert_clean_text(
            doc.description_text, "search_doc.description_text"
        )
        anti_leakage.assert_clean_text(doc.surface_terms, "search_doc.surface_terms")

    # ------------------------------------------------------------------
    # Write APIs
    # ------------------------------------------------------------------
    def upsert_node(self, node: KGNode) -> None:
        self._validate_node(node)
        props_json = _json_dumps(node.properties)
        try:
            self._conn.execute(
                """
                INSERT INTO nodes (
                    node_id, node_type, title, summary, cve_id,
                    properties_json, source_url, source_type, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    node_type = excluded.node_type,
                    title = excluded.title,
                    summary = excluded.summary,
                    cve_id = excluded.cve_id,
                    properties_json = excluded.properties_json,
                    source_url = excluded.source_url,
                    source_type = excluded.source_type,
                    created_at = excluded.created_at
                """,
                (
                    node.node_id,
                    NodeType(node.node_type).value,
                    node.title,
                    node.summary,
                    node.cve_id,
                    props_json,
                    node.source_url,
                    SourceType(node.source_type).value,
                    node.created_at,
                ),
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def upsert_detail(self, detail: NodeDetail) -> None:
        self._validate_detail(detail)
        source_urls_json = _json_dumps(detail.source_urls)
        provenance_json = _json_dumps(detail.provenance)
        try:
            self._conn.execute(
                """
                INSERT INTO node_details (
                    node_id, content_format, content, content_chars,
                    source_urls_json, provenance_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    content_format = excluded.content_format,
                    content = excluded.content,
                    content_chars = excluded.content_chars,
                    source_urls_json = excluded.source_urls_json,
                    provenance_json = excluded.provenance_json
                """,
                (
                    detail.node_id,
                    detail.content_format,
                    detail.content,
                    len(detail.content),
                    source_urls_json,
                    provenance_json,
                ),
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def upsert_edge(self, edge: KGEdge) -> int:
        self._validate_edge(edge)
        try:
            self._conn.execute(
                """
                INSERT INTO edges (
                    source_id, relation, target_id, source_url,
                    source_type, confidence, evidence
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_id, relation, target_id) DO UPDATE SET
                    source_url = excluded.source_url,
                    source_type = excluded.source_type,
                    confidence = excluded.confidence,
                    evidence = excluded.evidence
                """,
                (
                    edge.source_id,
                    RelationType(edge.relation).value,
                    edge.target_id,
                    edge.source_url,
                    SourceType(edge.source_type).value,
                    float(edge.confidence),
                    edge.evidence,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                """
                SELECT id FROM edges
                WHERE source_id = ? AND relation = ? AND target_id = ?
                """,
                (
                    edge.source_id,
                    RelationType(edge.relation).value,
                    edge.target_id,
                ),
            ).fetchone()
            return int(row["id"]) if row is not None else 0
        except Exception:
            self._conn.rollback()
            raise

    def upsert_search_doc(self, doc: CVESearchDoc) -> None:
        self._validate_search_doc(doc)
        try:
            self._conn.execute(
                """
                INSERT INTO cve_search_docs (
                    cve_id, identifiers, product_terms,
                    description_text, surface_terms
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    identifiers = excluded.identifiers,
                    product_terms = excluded.product_terms,
                    description_text = excluded.description_text,
                    surface_terms = excluded.surface_terms
                """,
                (
                    doc.cve_id,
                    doc.identifiers,
                    doc.product_terms,
                    doc.description_text,
                    doc.surface_terms,
                ),
            )
            self._conn.execute(
                "DELETE FROM cve_fts WHERE cve_id = ?", (doc.cve_id,)
            )
            self._conn.execute(
                """
                INSERT INTO cve_fts (
                    cve_id, identifiers, product_terms,
                    description_text, surface_terms
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    doc.cve_id,
                    doc.identifiers,
                    doc.product_terms,
                    doc.description_text,
                    doc.surface_terms,
                ),
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def rebuild_fts_index(self) -> int:
        try:
            self._conn.execute("DELETE FROM cve_fts")
            rows = self._conn.execute(
                """
                SELECT cve_id, identifiers, product_terms,
                       description_text, surface_terms
                FROM cve_search_docs
                ORDER BY cve_id
                """
            ).fetchall()
            for row in rows:
                self._conn.execute(
                    """
                    INSERT INTO cve_fts (
                        cve_id, identifiers, product_terms,
                        description_text, surface_terms
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        row["cve_id"],
                        row["identifiers"],
                        row["product_terms"],
                        row["description_text"],
                        row["surface_terms"],
                    ),
                )
            self._conn.commit()
            return len(rows)
        except Exception:
            self._conn.rollback()
            raise

    # ------------------------------------------------------------------
    # Read APIs
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_node(row: sqlite3.Row) -> KGNode:
        return KGNode(
            node_id=row["node_id"],
            node_type=NodeType(row["node_type"]),
            title=row["title"],
            summary=row["summary"],
            cve_id=row["cve_id"],
            properties=_json_load_dict(row["properties_json"]),
            source_url=row["source_url"],
            source_type=SourceType(row["source_type"]),
            created_at=row["created_at"],
        )

    @staticmethod
    def _row_to_edge(row: sqlite3.Row) -> KGEdge:
        return KGEdge(
            id=int(row["id"]) if row["id"] is not None else None,
            source_id=row["source_id"],
            relation=RelationType(row["relation"]),
            target_id=row["target_id"],
            source_url=row["source_url"],
            source_type=SourceType(row["source_type"]),
            confidence=float(row["confidence"]),
            evidence=row["evidence"],
        )

    def get_node(self, node_id: str) -> KGNode | None:
        row = self._conn.execute(
            "SELECT * FROM nodes WHERE node_id = ?", (node_id,)
        ).fetchone()
        return self._row_to_node(row) if row is not None else None

    def get_nodes(self, node_ids: Sequence[str]) -> list[KGNode]:
        if not node_ids:
            return []
        unique_ids = list(dict.fromkeys(node_ids))
        placeholders = ", ".join("?" for _ in unique_ids)
        rows = self._conn.execute(
            f"SELECT * FROM nodes WHERE node_id IN ({placeholders})",
            unique_ids,
        ).fetchall()
        mapping = {row["node_id"]: self._row_to_node(row) for row in rows}
        return [mapping[nid] for nid in node_ids if nid in mapping]

    def get_detail(self, node_id: str) -> NodeDetail | None:
        row = self._conn.execute(
            "SELECT * FROM node_details WHERE node_id = ?", (node_id,)
        ).fetchone()
        if row is None:
            return None
        content = row["content"]
        return NodeDetail(
            node_id=row["node_id"],
            content_format=row["content_format"],
            content=content,
            content_chars=int(row["content_chars"])
            if row["content_chars"] is not None
            else len(content),
            source_urls=[str(u) for u in _json_load_list(row["source_urls_json"])],
            provenance=_json_load_dict(row["provenance_json"]),
        )

    def get_details(
        self,
        node_ids: Sequence[str],
        max_chars_per_node: int = 8000,
    ) -> list[NodeDetailItem]:
        if not node_ids:
            return []
        max_chars = max(0, int(max_chars_per_node))
        unique_ids = list(dict.fromkeys(node_ids))
        placeholders = ", ".join("?" for _ in unique_ids)
        rows = self._conn.execute(
            f"""
            SELECT d.node_id, d.content_format, d.content,
                   d.content_chars, d.source_urls_json, d.provenance_json,
                   n.node_type, n.title
            FROM node_details AS d
            JOIN nodes AS n ON n.node_id = d.node_id
            WHERE d.node_id IN ({placeholders})
            """,
            unique_ids,
        ).fetchall()
        mapping = {row["node_id"]: row for row in rows}
        items: list[NodeDetailItem] = []
        for node_id in node_ids:
            row = mapping.get(node_id)
            if row is None:
                continue
            full_content = row["content"]
            total_chars = len(full_content)
            truncated = total_chars > max_chars
            content = full_content[:max_chars] if truncated else full_content
            items.append(
                NodeDetailItem(
                    node_id=row["node_id"],
                    node_type=NodeType(row["node_type"]),
                    title=row["title"],
                    content_format=row["content_format"],
                    content=content,
                    truncated=truncated,
                    total_chars=total_chars,
                    source_urls=[
                        str(u) for u in _json_load_list(row["source_urls_json"])
                    ],
                    provenance=_json_load_dict(row["provenance_json"]),
                )
            )
        return items

    def get_cve_subgraph(self, cve_id: str) -> SubgraphResponse | None:
        root_row = self._conn.execute(
            "SELECT * FROM nodes WHERE node_id = ? AND node_type = 'CVE'",
            (cve_id,),
        ).fetchone()
        if root_row is None:
            root_row = self._conn.execute(
                """
                SELECT * FROM nodes
                WHERE node_type = 'CVE' AND cve_id = ?
                ORDER BY node_id LIMIT 1
                """,
                (cve_id,),
            ).fetchone()
        if root_row is None:
            return None

        root_id = root_row["node_id"]
        included: set[str] = {root_id}

        def _node_types(node_ids: Iterable[str]) -> dict[str, str]:
            ids = sorted(set(node_ids))
            if not ids:
                return {}
            ph = ", ".join("?" for _ in ids)
            rows = self._conn.execute(
                f"SELECT node_id, node_type FROM nodes WHERE node_id IN ({ph})",
                ids,
            ).fetchall()
            return {str(row["node_id"]): str(row["node_type"]) for row in rows}

        # Hop 1: every edge connected to the root CVE, collecting its non-CVE
        # neighbors. Other CVE nodes are never pulled into the subgraph.
        hop1_neighbors: set[str] = set()
        for row in self._conn.execute(
            "SELECT * FROM edges WHERE source_id = ? OR target_id = ?",
            (root_id, root_id),
        ).fetchall():
            for endpoint in (row["source_id"], row["target_id"]):
                if str(endpoint) != root_id:
                    hop1_neighbors.add(str(endpoint))
        hop1_types = _node_types(hop1_neighbors)
        hop1_non_cve: set[str] = {
            nid
            for nid in hop1_neighbors
            if hop1_types.get(nid) not in (None, "CVE")
        }
        included.update(hop1_non_cve)

        # Hop 2: follow ONLY outgoing edges from non-CVE hop-1 neighbors
        # (e.g. ExploitPattern -> AttackSurface, Product -> ComponentAPI).
        # Incoming edges on shared Product/Weakness nodes are ignored so
        # sibling CVEs sharing them are never traversed.
        if hop1_non_cve:
            sorted_hop1 = sorted(hop1_non_cve)
            placeholders = ", ".join("?" for _ in sorted_hop1)
            hop2_rows = self._conn.execute(
                f"SELECT * FROM edges WHERE source_id IN ({placeholders})",
                sorted_hop1,
            ).fetchall()
            target_types = _node_types(
                str(row["target_id"])
                for row in hop2_rows
                if str(row["target_id"]) not in included
            )
            for row in hop2_rows:
                target = str(row["target_id"])
                if target_types.get(target) == "CVE":
                    continue
                if target in target_types:
                    included.add(target)

        included_list = sorted(included)
        node_placeholders = ", ".join("?" for _ in included_list)
        node_rows = self._conn.execute(
            f"SELECT * FROM nodes WHERE node_id IN ({node_placeholders})",
            included_list,
        ).fetchall()
        node_rows_by_id = {row["node_id"]: row for row in node_rows}
        # Keep only endpoints that actually exist (FKs guarantee this).
        included = {nid for nid in included if nid in node_rows_by_id}
        included_list = sorted(included)

        detail_rows = self._conn.execute(
            f"""
            SELECT node_id, content_chars FROM node_details
            WHERE node_id IN ({node_placeholders})
            """,
            included_list,
        ).fetchall()
        detail_chars = {
            row["node_id"]: int(row["content_chars"] or 0) for row in detail_rows
        }

        ordered_ids = [root_id] + sorted(nid for nid in included if nid != root_id)
        summaries: list[SubgraphNodeSummary] = []
        for nid in ordered_ids:
            row = node_rows_by_id[nid]
            node_type = NodeType(row["node_type"])
            has_detail = nid in detail_chars
            properties = (
                _json_load_dict(row["properties_json"])
                if node_type in _SUBGRAPH_PROPERTY_TYPES
                else {}
            )
            summaries.append(
                SubgraphNodeSummary(
                    node_id=row["node_id"],
                    node_type=node_type,
                    title=row["title"],
                    summary=_concise_summary(row["summary"]),
                    cve_id=row["cve_id"],
                    source_url=row["source_url"],
                    source_type=SourceType(row["source_type"]),
                    properties=properties,
                    has_detail=has_detail,
                    detail_chars=detail_chars.get(nid, 0),
                )
            )

        edges: list[KGEdge] = []
        if included_list:
            edge_placeholders = ", ".join("?" for _ in included_list)
            edge_rows = self._conn.execute(
                f"""
                SELECT * FROM edges
                WHERE source_id IN ({edge_placeholders})
                  AND target_id IN ({edge_placeholders})
                ORDER BY id
                """,
                included_list + included_list,
            ).fetchall()
            edges = [self._row_to_edge(row) for row in edge_rows]

        return SubgraphResponse(
            cve_id=root_row["cve_id"] or root_id,
            nodes=summaries,
            edges=edges,
        )

    # ------------------------------------------------------------------
    # Metadata / stats
    # ------------------------------------------------------------------
    def set_meta(self, key: str, value: str) -> None:
        try:
            self._conn.execute(
                """
                INSERT INTO meta (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key = ?", (key,)
        ).fetchone()
        return row["value"] if row is not None else default

    def list_cve_ids(self) -> list[str]:
        rows = self._conn.execute(
            """
            SELECT node_id FROM nodes
            WHERE node_type = 'CVE'
            ORDER BY node_id
            """
        ).fetchall()
        return [row["node_id"] for row in rows]

    def stats(self) -> dict[str, Any]:
        def _count(table: str) -> int:
            return int(
                self._conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()[
                    "c"
                ]
            )

        nodes_by_type = {t.value: 0 for t in NodeType}
        for row in self._conn.execute(
            "SELECT node_type, COUNT(*) AS c FROM nodes GROUP BY node_type"
        ).fetchall():
            nodes_by_type[row["node_type"]] = int(row["c"])

        edges_by_relation = {r.value: 0 for r in RelationType}
        for row in self._conn.execute(
            "SELECT relation, COUNT(*) AS c FROM edges GROUP BY relation"
        ).fetchall():
            edges_by_relation[row["relation"]] = int(row["c"])

        return {
            "db_path": str(self.db_path),
            "nodes": _count("nodes"),
            "node_details": _count("node_details"),
            "edges": _count("edges"),
            "search_docs": _count("cve_search_docs"),
            "nodes_by_type": nodes_by_type,
            "edges_by_relation": edges_by_relation,
        }
