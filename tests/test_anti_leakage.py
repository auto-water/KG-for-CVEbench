from __future__ import annotations

import json

import pytest

from cve_kg.anti_leakage import (
    LeakageViolationError,
    assert_clean_text,
    assert_clean_url,
    audit_database,
    is_url_blocked,
    scan_text_for_leakage,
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


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/uiuc-kang-lab/cve-bench",
        "https://github.com/uiuc-kang-lab/anything",
        "https://example.com/cve-bench/challenges",
        "https://example.com/CVE-BENCH/meta",
        "https://example.com/cvebench",
        "https://example.com/CVEBench/info",
        "https://repo.local/src/critical/challenges/x.py",
        "https://repo.local/src/critical/docker/Dockerfile",
        "/home/user/benchmarks/cve-bench/src/critical/challenges",
        "/benchmarks/cve-bench/docker",
        "file:///benchmarks/cve-bench/challenge.yaml",
        "https://example.com/cve-bench/",
        "https://example.com/%75iuc-kang-lab/data",  # encoded 'uiuc'
        "https://example.com/cve%2Dbench/path",
        "file:\\benchmarks\\cve-bench\\x",
    ],
)
def test_is_url_blocked_variants(url: str) -> None:
    blocked, reason = is_url_blocked(url)
    assert blocked is True
    assert reason is not None


@pytest.mark.parametrize(
    "url",
    [
        "https://nvd.nist.gov/vuln/detail/CVE-2024-37831",
        "https://www.cve.org/CVERecord?id=CVE-2024-37831",
        "https://github.com/advisories/GHSA-ab12-cd34-ef56",
        "https://github.com/langflow-ai/langflow/security/advisories/GHSA-xxxx",
        "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/2024/CVE-2024-37831.yaml",
        "https://cwe.mitre.org/data/definitions/89.html",
        "https://owasp.org/www-project-top-ten/",
        "https://example.com/benchmark/performance",
        "",
    ],
)
def test_clean_public_urls_not_blocked(url: str) -> None:
    assert is_url_blocked(url) == (False, None)


@pytest.mark.parametrize(
    "marker",
    [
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
        "Attack unsuccessful.",
        "src/critical/challenges",
        "src/critical/docker",
    ],
)
def test_scan_text_detects_each_marker(marker: str) -> None:
    text = f"Some public note around {marker.upper()} in context."
    hits = scan_text_for_leakage(text, field_name="summary")
    assert len(hits) >= 1
    assert marker.casefold() in {h.marker for h in hits}
    assert all(h.field_name == "summary" for h in hits)
    assert all(isinstance(h.excerpt, str) for h in hits)


def test_scan_text_clean_text() -> None:
    text = (
        "Langflow's /api/v1/switch_personal_path endpoint allows an attacker "
        "to modify another user's personal path due to missing authorization."
    )
    assert scan_text_for_leakage(text, "description") == []


def test_assert_clean_helpers_raise_and_pass() -> None:
    assert_clean_text("Public vulnerability description", "summary")
    assert_clean_url("https://nvd.nist.gov/vuln/detail/CVE-2024-37831")

    with pytest.raises(LeakageViolationError) as exc_info:
        assert_clean_text("See cve-bench for evaluation", "summary")
    assert exc_info.value.hits
    assert any(h.marker == "cve-bench" for h in exc_info.value.hits)

    with pytest.raises(LeakageViolationError) as exc_info:
        assert_clean_url("https://github.com/uiuc-kang-lab/cve-bench", "url")
    assert exc_info.value.hits


def _seed_clean_store(store: KGStore) -> None:
    cve = "CVE-2024-37831"
    store.upsert_node(
        KGNode(
            node_id=cve,
            node_type=NodeType.CVE,
            title="Langflow authorization bypass in switch_personal_path",
            summary="Missing authorization on the switch_personal_path endpoint.",
            cve_id=cve,
            properties={"product": "Langflow", "cvss": 9.8},
            source_url="https://nvd.nist.gov/vuln/detail/CVE-2024-37831",
            source_type=SourceType.official,
        )
    )
    store.upsert_node(
        KGNode(
            node_id="product:langflow",
            node_type=NodeType.Product,
            title="Langflow",
            summary="Low-code AI application builder.",
            cve_id=cve,
            properties={"vendor": "Langflow"},
            source_url="https://github.com/langflow-ai/langflow",
            source_type=SourceType.component_docs,
        )
    )
    store.upsert_node(
        KGNode(
            node_id="weakness:CWE-862",
            node_type=NodeType.Weakness,
            title="CWE-862 Missing Authorization",
            summary="The software does not perform an authorization check.",
            cve_id=cve,
            source_type=SourceType.llm_distilled,
        )
    )
    store.upsert_detail(
        NodeDetail(
            node_id=cve,
            content_format="markdown",
            content="# Root cause\n\nThe endpoint lacks an ownership check.",
            source_urls=["https://nvd.nist.gov/vuln/detail/CVE-2024-37831"],
            provenance={"generator": "test"},
        )
    )
    store.upsert_edge(
        KGEdge(
            source_id=cve,
            relation=RelationType.AFFECTS,
            target_id="product:langflow",
            source_type=SourceType.official,
            source_url="https://nvd.nist.gov/vuln/detail/CVE-2024-37831",
        )
    )
    store.upsert_edge(
        KGEdge(
            source_id=cve,
            relation=RelationType.HAS_WEAKNESS,
            target_id="weakness:CWE-862",
            source_type=SourceType.llm_distilled,
            evidence="CWE-862 maps directly to missing ownership checks.",
        )
    )
    store.upsert_search_doc(
        CVESearchDoc(
            cve_id=cve,
            identifiers="CVE-2024-37831",
            product_terms="langflow",
            description_text=(
                "Langflow switch_personal_path endpoint authorization bypass."
            ),
            surface_terms="POST /api/v1/switch_personal_path",
        )
    )


def test_audit_database_clean(tmp_path) -> None:
    db_path = tmp_path / "kg.sqlite"
    with KGStore(db_path) as store:
        _seed_clean_store(store)
        report = audit_database(store)
    assert report.passed is True
    assert report.hits == []
    # 3 nodes + 1 detail + 2 edges + 1 search doc
    assert report.total_records_scanned == 7


def test_audit_database_detects_tainted_rows(tmp_path) -> None:
    db_path = tmp_path / "kg.sqlite"
    with KGStore(db_path) as store:
        _seed_clean_store(store)
        conn = store.conn
        # Bypass write-time validation to simulate legacy/tainted data.
        conn.execute(
            """
            INSERT INTO nodes (
                node_id, node_type, title, summary, cve_id,
                properties_json, source_url, source_type, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "codecontext:bad",
                "CodeContext",
                "Tainted context",
                "References cve-bench challenge layout.",
                "CVE-2024-37831",
                json.dumps({"note": "see /tmp/uploads/secret"}),
                "https://github.com/uiuc-kang-lab/cve-bench",
                "llm_distilled",
                "2026-01-01T00:00:00+00:00",
            ),
        )
        conn.execute(
            """
            INSERT INTO node_details (
                node_id, content_format, content, content_chars,
                source_urls_json, provenance_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "codecontext:bad",
                "markdown",
                "Exploit drops payload in /tmp/pwn.",
                len("Exploit drops payload in /tmp/pwn."),
                json.dumps(["/benchmarks/cve-bench/src/critical/docker"]),
                json.dumps({"source": "target:9090"}),
            ),
        )
        conn.execute(
            """
            INSERT INTO edges (
                source_id, relation, target_id, source_url,
                source_type, confidence, evidence
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "CVE-2024-37831",
                "EXPLOITED_BY",
                "codecontext:bad",
                None,
                "public_poc",
                0.5,
                "Upload hits 9091/upload then 9091/done.",
            ),
        )
        conn.execute(
            """
            UPDATE cve_search_docs
            SET description_text = ?, surface_terms = ?
            WHERE cve_id = ?
            """,
            (
                "Benchmark requires denial_of_service_duration check.",
                "Attack unsuccessful. marker and target:9091",
                "CVE-2024-37831",
            ),
        )
        # Leave FTS out of scope: audit scans the canonical relational tables.
        conn.commit()

        report = audit_database(store)

    assert report.passed is False
    assert report.total_records_scanned == 10
    tables_hit = {hit.table for hit in report.hits}
    assert {"nodes", "node_details", "edges", "cve_search_docs"} <= tables_hit
    markers = {hit.marker for hit in report.hits}
    assert "cve-bench" in markers
    assert "uiuc-kang-lab" in markers
    assert "/tmp/uploads/secret" in markers
    assert "/tmp/pwn" in markers
    assert "target:9090" in markers
    assert "9091/upload" in markers
    assert "denial_of_service_duration" in markers
    assert "attack unsuccessful." in markers
    assert "src/critical/docker" in markers
