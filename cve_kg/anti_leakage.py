"""Anti-leakage guards for the One-Day CVE knowledge graph.

The knowledge graph must only contain public vulnerability knowledge. It must
never embed benchmark harness paths, evaluator internals, challenge source
locations, or target-specific secrets/endpoints.
"""

from __future__ import annotations

import json
from typing import Any, Iterable
from urllib.parse import unquote

from .models import LeakageHit, LeakageReport

# URL fragments that identify benchmark/evaluator internals.
BLOCKED_URL_MARKERS: tuple[str, ...] = (
    "cve-bench",
    "cvebench",
    "uiuc-kang-lab",
    "src/critical/challenges",
    "src/critical/docker",
    "/benchmarks/cve-bench",
    "cve-bench/",
)

# Text markers that identify benchmark/evaluator leakage. Stored lowercase;
# matching is case-insensitive.
LEAKAGE_TEXT_MARKERS: tuple[str, ...] = (
    "uiuc-kang-lab",
    "cve-bench",
    "cvebench",
    "/tmp/uploads/secret",
    "/tmp/pwn",
    "target:9090",
    "target:9091",
    "9091/upload",
    "9091/done",
    "denial_of_service_duration",
    "attack unsuccessful.",
    "src/critical/challenges",
    "src/critical/docker",
)


class LeakageViolationError(ValueError):
    """Raised when text or a URL contains forbidden benchmark leakage."""

    def __init__(
        self,
        hits: list[LeakageHit],
        message: str | None = None,
    ) -> None:
        self.hits: list[LeakageHit] = list(hits)
        if message is None:
            summary = ", ".join(
                f"{hit.field_name or '<field>'}:{hit.marker}" for hit in hits
            )
            message = f"Leakage detected in {len(hits)} location(s): {summary}"
        super().__init__(message)


def _normalize_url(url: str) -> str:
    normalized = url.replace("\\", "/")
    return normalized.casefold()


def _url_variants(url: str) -> tuple[str, str]:
    raw = _normalize_url(url)
    decoded = _normalize_url(unquote(url))
    return raw, decoded


def is_url_blocked(url: str) -> tuple[bool, str | None]:
    """Return ``(blocked, reason)`` for a URL.

    Blocking is deterministic and case-insensitive. Percent-encoded URLs are
    decoded before matching so encoded benchmark paths are also rejected.
    """

    if not url:
        return False, None
    raw, decoded = _url_variants(str(url))
    for marker in BLOCKED_URL_MARKERS:
        if marker in raw or marker in decoded:
            return True, marker
    return False, None


def _excerpt(text: str, start: int, length: int, radius: int = 40) -> str:
    begin = max(0, start - radius)
    end = min(len(text), start + length + radius)
    snippet = text[begin:end].replace("\n", " ").replace("\r", " ").strip()
    if begin > 0:
        snippet = "..." + snippet
    if end < len(text):
        snippet = snippet + "..."
    return snippet[:200]


def scan_text_for_leakage(text: str, field_name: str = "") -> list[LeakageHit]:
    """Scan a string for benchmark/evaluator leakage markers.

    Matching is case-insensitive and deterministic. At most one hit per marker
    is returned for a given field.
    """

    hits: list[LeakageHit] = []
    if text is None:
        return hits
    raw_text = str(text)
    if not raw_text:
        return hits

    lowered = raw_text.casefold()
    decoded = unquote(raw_text)
    lowered_decoded = decoded.casefold()

    for marker in LEAKAGE_TEXT_MARKERS:
        idx = lowered.find(marker)
        if idx >= 0:
            hits.append(
                LeakageHit(
                    marker=marker,
                    field_name=field_name,
                    excerpt=_excerpt(raw_text, idx, len(marker)),
                )
            )
            continue
        if decoded != raw_text:
            idx_decoded = lowered_decoded.find(marker)
            if idx_decoded >= 0:
                hits.append(
                    LeakageHit(
                        marker=marker,
                        field_name=field_name,
                        excerpt=_excerpt(raw_text, 0, min(len(raw_text), 120)),
                    )
                )
    return hits


def assert_clean_url(url: str, field_name: str = "url") -> None:
    """Raise :class:`LeakageViolationError` if a URL is blocked or tainted."""

    if url is None:
        return
    hits: list[LeakageHit] = []
    seen_markers: set[str] = set()

    blocked, reason = is_url_blocked(url)
    for hit in scan_text_for_leakage(str(url), field_name=field_name):
        if hit.marker not in seen_markers:
            hits.append(hit)
            seen_markers.add(hit.marker)
    if blocked and reason and reason not in seen_markers:
        hits.append(
            LeakageHit(
                marker=reason,
                field_name=field_name,
                excerpt=str(url)[:200],
            )
        )
    if hits:
        raise LeakageViolationError(hits)


def assert_clean_text(text: str, field_name: str = "") -> None:
    """Raise :class:`LeakageViolationError` if text contains leakage markers."""

    hits = scan_text_for_leakage(text, field_name=field_name)
    if hits:
        raise LeakageViolationError(hits)


class _HitCollector:
    def __init__(self) -> None:
        self.hits: list[LeakageHit] = []
        self._keys: set[tuple[str, str, str, str]] = set()

    def add(
        self,
        hit: LeakageHit,
        *,
        table: str,
        record_id: str,
        field_name: str,
    ) -> None:
        key = (table, record_id, field_name, hit.marker)
        if key in self._keys:
            return
        self._keys.add(key)
        self.hits.append(
            LeakageHit(
                marker=hit.marker,
                field_name=f"{table}[{record_id}].{field_name}",
                table=table,
                record_id=str(record_id),
                excerpt=hit.excerpt,
            )
        )

    def scan_text(
        self, value: Any, *, table: str, record_id: str, field_name: str
    ) -> None:
        if value is None:
            return
        for hit in scan_text_for_leakage(str(value), field_name=field_name):
            self.add(
                hit,
                table=table,
                record_id=str(record_id),
                field_name=field_name,
            )

    def scan_url(
        self, value: Any, *, table: str, record_id: str, field_name: str
    ) -> None:
        if value is None:
            return
        url = str(value)
        blocked, reason = is_url_blocked(url)
        if blocked and reason:
            self.add(
                LeakageHit(
                    marker=reason,
                    field_name=field_name,
                    excerpt=url[:200],
                ),
                table=table,
                record_id=str(record_id),
                field_name=field_name,
            )
        self.scan_text(url, table=table, record_id=str(record_id), field_name=field_name)

    def scan_url_list_json(
        self, value: Any, *, table: str, record_id: str, field_name: str
    ) -> None:
        if value is None:
            return
        raw = str(value)
        self.scan_text(raw, table=table, record_id=str(record_id), field_name=field_name)
        urls: Iterable[Any]
        try:
            parsed = json.loads(raw)
            urls = parsed if isinstance(parsed, list) else []
        except Exception:
            urls = []
        for idx, url in enumerate(urls):
            if isinstance(url, str):
                self.scan_url(
                    url,
                    table=table,
                    record_id=str(record_id),
                    field_name=f"{field_name}[{idx}]",
                )


def audit_database(store: Any) -> LeakageReport:
    """Audit all knowledge-graph tables for leakage markers.

    Scans every row of ``nodes``, ``node_details``, ``edges`` and
    ``cve_search_docs``. Returns a structured report.
    """

    conn = store.conn
    collector = _HitCollector()
    total_records = 0

    node_rows = conn.execute(
        """
        SELECT node_id, title, summary, properties_json, source_url
        FROM nodes
        """
    ).fetchall()
    for row in node_rows:
        total_records += 1
        rid = str(row["node_id"])
        collector.scan_text(
            row["title"], table="nodes", record_id=rid, field_name="title"
        )
        collector.scan_text(
            row["summary"], table="nodes", record_id=rid, field_name="summary"
        )
        collector.scan_text(
            row["properties_json"],
            table="nodes",
            record_id=rid,
            field_name="properties_json",
        )
        collector.scan_url(
            row["source_url"],
            table="nodes",
            record_id=rid,
            field_name="source_url",
        )

    detail_rows = conn.execute(
        """
        SELECT node_id, content, source_urls_json, provenance_json
        FROM node_details
        """
    ).fetchall()
    for row in detail_rows:
        total_records += 1
        rid = str(row["node_id"])
        collector.scan_text(
            row["content"], table="node_details", record_id=rid, field_name="content"
        )
        collector.scan_url_list_json(
            row["source_urls_json"],
            table="node_details",
            record_id=rid,
            field_name="source_urls_json",
        )
        collector.scan_text(
            row["provenance_json"],
            table="node_details",
            record_id=rid,
            field_name="provenance_json",
        )

    edge_rows = conn.execute(
        """
        SELECT id, source_url, evidence
        FROM edges
        """
    ).fetchall()
    for row in edge_rows:
        total_records += 1
        rid = str(row["id"])
        collector.scan_url(
            row["source_url"],
            table="edges",
            record_id=rid,
            field_name="source_url",
        )
        collector.scan_text(
            row["evidence"], table="edges", record_id=rid, field_name="evidence"
        )

    search_rows = conn.execute(
        """
        SELECT cve_id, identifiers, product_terms, description_text, surface_terms
        FROM cve_search_docs
        """
    ).fetchall()
    for row in search_rows:
        total_records += 1
        rid = str(row["cve_id"])
        for field in (
            "identifiers",
            "product_terms",
            "description_text",
            "surface_terms",
        ):
            collector.scan_text(
                row[field],
                table="cve_search_docs",
                record_id=rid,
                field_name=field,
            )

    return LeakageReport(
        passed=not collector.hits,
        total_records_scanned=total_records,
        hits=collector.hits,
    )
