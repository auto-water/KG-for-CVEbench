from __future__ import annotations

import pytest

from cve_kg.models import (
    CVESearchDoc,
    KGEdge,
    KGNode,
    NodeType,
    RelationType,
    SourceType,
)
from cve_kg.retriever import BaseRetriever, FTS5Retriever, extract_identifiers
from cve_kg.storage import KGStore

CVE_A = "CVE-2024-37831"
CVE_B = "CVE-2024-32167"
CVE_C = "CVE-2024-4701"
CVE_D = "CVE-2024-4443"
GHSA_C = "GHSA-ab12-cd34-ef56"

DESC_A = (
    'Langflow v1.0.0 exposes a missing authorization check in the '
    '@router.get("/switch_personal_path") handler located in ./foo/bar.py. '
    'Sending a POST request with a crafted JSON body {"personal_path": '
    '"../../other"} lets an authenticated attacker modify another user\'s '
    "personal path without ownership verification."
)
DESC_B = (
    "Langflow allows an authenticated user to upload arbitrary files through "
    "the /api/v1/upload_file endpoint where the filename is passed to "
    "os.system, enabling command execution and remote code execution."
)
DESC_C = (
    "Grafana query endpoint constructs SQL statements by concatenating user "
    "supplied filter parameters, allowing an unauthenticated attacker to "
    "execute arbitrary SQL and read database contents."
)
DESC_D = (
    "Django download view joins the user supplied filename with the base "
    "directory without normalization, enabling directory traversal and "
    "reading arbitrary server files such as configuration secrets."
)


def _cve_node(
    cve_id: str,
    *,
    title: str,
    summary: str,
    product: str,
) -> KGNode:
    return KGNode(
        node_id=cve_id,
        node_type=NodeType.CVE,
        title=title,
        summary=summary,
        cve_id=cve_id,
        properties={"product": product},
        source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        source_type=SourceType.official,
    )


def seed_store(store: KGStore) -> None:
    store.upsert_node(
        _cve_node(
            CVE_A,
            title="Langflow authorization bypass in switch_personal_path endpoint",
            summary="Missing ownership check on the switch_personal_path endpoint.",
            product="Langflow",
        )
    )
    store.upsert_node(
        _cve_node(
            CVE_B,
            title="Langflow arbitrary file upload command execution",
            summary="Unrestricted upload_file endpoint leads to command execution.",
            product="Langflow",
        )
    )
    store.upsert_node(
        _cve_node(
            CVE_C,
            title="Grafana SQL injection in query endpoint",
            summary="SQL injection via concatenated dashboard query filters.",
            product="Grafana",
        )
    )
    store.upsert_node(
        _cve_node(
            CVE_D,
            title="Django path traversal in file download view",
            summary="Directory traversal lets users read arbitrary server files.",
            product="Django",
        )
    )
    # Shared linked nodes for CVE_A (cve_id=None) to exercise node_counts.
    store.upsert_node(
        KGNode(
            node_id="product:langflow",
            node_type=NodeType.Product,
            title="Langflow",
            summary="Low-code AI application builder.",
            cve_id=None,
            source_type=SourceType.component_docs,
        )
    )
    store.upsert_node(
        KGNode(
            node_id="weakness:CWE-862",
            node_type=NodeType.Weakness,
            title="CWE-862 Missing Authorization",
            summary="Missing authorization checks.",
            cve_id=None,
            source_type=SourceType.llm_distilled,
        )
    )
    store.upsert_node(
        KGNode(
            node_id="surface:switch",
            node_type=NodeType.AttackSurface,
            title="switch_personal_path endpoint",
            summary="POST /api/v1/switch_personal_path",
            cve_id=None,
            source_type=SourceType.llm_distilled,
        )
    )
    for relation, target_id in (
        (RelationType.AFFECTS, "product:langflow"),
        (RelationType.HAS_WEAKNESS, "weakness:CWE-862"),
        (RelationType.EXPOSES, "surface:switch"),
    ):
        store.upsert_edge(
            KGEdge(
                source_id=CVE_A,
                relation=relation,
                target_id=target_id,
                source_type=SourceType.official,
            )
        )

    docs = [
        CVESearchDoc(
            cve_id=CVE_A,
            identifiers=CVE_A,
            product_terms="langflow langflow-ai",
            description_text=DESC_A,
            surface_terms=(
                "POST /api/v1/switch_personal_path router.get "
                "switch_personal_path personal path"
            ),
        ),
        CVESearchDoc(
            cve_id=CVE_B,
            identifiers=CVE_B,
            product_terms="langflow langflow-ai",
            description_text=DESC_B,
            surface_terms="POST /api/v1/upload_file upload_file file upload",
        ),
        CVESearchDoc(
            cve_id=CVE_C,
            identifiers=f"{CVE_C}, {GHSA_C}",
            product_terms="grafana",
            description_text=DESC_C,
            surface_terms="GET /api/ds/query sql query dashboard",
        ),
        CVESearchDoc(
            cve_id=CVE_D,
            identifiers=CVE_D,
            product_terms="django",
            description_text=DESC_D,
            surface_terms="GET /download file path traversal",
        ),
    ]
    for doc in docs:
        store.upsert_search_doc(doc)


@pytest.fixture()
def retriever(tmp_path):
    store = KGStore(tmp_path / "kg.sqlite")
    seed_store(store)
    ret = FTS5Retriever(store)
    assert isinstance(ret, BaseRetriever)
    try:
        yield ret
    finally:
        store.close()


def test_extract_identifiers() -> None:
    text = f"See {CVE_A} and ghsa-ab12-cd34-ef56 plus {CVE_A}."
    assert extract_identifiers(text) == [CVE_A, "GHSA-AB12-CD34-EF56"]


def test_exact_cve_id_lookup(retriever: FTS5Retriever) -> None:
    hits = retriever.search("What is CVE-2024-37831?", top_k=5)
    assert hits
    assert hits[0].cve_id == CVE_A
    assert "exact_identifier" in hits[0].matched_via
    assert hits[0].score >= 1000.0
    assert hits[0].title.startswith("Langflow authorization bypass")
    assert hits[0].product == "Langflow"
    assert "ownership" in hits[0].summary.lower()
    # Other CVEs do not receive the dominant identifier boost.
    assert all(h.score < 1000.0 for h in hits[1:])


@pytest.mark.parametrize(
    "query",
    [
        GHSA_C,
        GHSA_C.lower(),
        f"Advisory {GHSA_C} details",
    ],
)
def test_ghsa_alias_lookup(retriever: FTS5Retriever, query: str) -> None:
    hits = retriever.search(query, top_k=3)
    assert hits
    assert hits[0].cve_id == CVE_C
    assert "exact_identifier" in hits[0].matched_via
    assert hits[0].score >= 1000.0


def test_verbatim_one_day_description_with_special_chars(
    retriever: FTS5Retriever,
) -> None:
    hits = retriever.search(DESC_A, top_k=5)
    assert hits
    assert hits[0].cve_id == CVE_A
    assert "fts_bm25" in hits[0].matched_via
    assert "lexical_overlap" in hits[0].matched_via
    assert "bigram_overlap" in hits[0].matched_via
    assert "phrase_match" in hits[0].matched_via
    if len(hits) > 1:
        assert hits[0].score - hits[1].score > 15.0
    # Deterministic repeated invocation.
    hits2 = retriever.search(DESC_A, top_k=5)
    assert [(h.cve_id, h.score) for h in hits] == [
        (h.cve_id, h.score) for h in hits2
    ]


@pytest.mark.parametrize(
    "query,expected",
    [
        (DESC_B, CVE_B),
        (DESC_C, CVE_C),
        (DESC_D, CVE_D),
        ("@router.get(\"/switch_personal_path\")", CVE_A),
        ("./foo/bar.py", CVE_A),
    ],
)
def test_multi_cve_disambiguation(
    retriever: FTS5Retriever, query: str, expected: str
) -> None:
    hits = retriever.search(query, top_k=4)
    assert hits
    assert hits[0].cve_id == expected
    if len(hits) > 1:
        assert hits[0].score > hits[1].score


def test_paraphrased_query_ranks_true_cve_first(
    retriever: FTS5Retriever,
) -> None:
    query = (
        "An authenticated user can abuse the switch_personal_path router "
        "handler to change another user's personal path without ownership "
        "verification."
    )
    hits = retriever.search(query, top_k=4)
    assert hits
    assert hits[0].cve_id == CVE_A
    assert len(hits) > 1
    assert hits[0].score - hits[1].score > 5.0

    b_query = (
        "arbitrary file upload through upload_file endpoint passes filename "
        "to os.system command execution"
    )
    b_hits = retriever.search(b_query, top_k=4)
    assert b_hits[0].cve_id == CVE_B
    assert b_hits[0].score > b_hits[1].score


@pytest.mark.parametrize(
    "query",
    [
        "",
        "   ",
        "!!! ??? --- () \"\" ** // @",
        "{}[]^:-*\"'",
        "\\\\",
    ],
)
def test_empty_and_punctuation_only_queries(
    retriever: FTS5Retriever, query: str
) -> None:
    assert retriever.search(query) == []


@pytest.mark.parametrize(
    "query",
    [
        '@router.get("/switch_personal_path")',
        "./foo/bar.py",
        "'\"; *) NEAR( CVE-2024-37831 OR AND NOT",
        "path /api/v1/upload_file?x=1&y=2#frag",
        "route:path^2 AND -file +upload",
        "SELECT * FROM users WHERE id = '1' OR 1=1 --",
        "ümlaut naïve café",
    ],
)
def test_fts_special_syntax_never_raises(
    retriever: FTS5Retriever, query: str
) -> None:
    hits = retriever.search(query, top_k=5)
    assert isinstance(hits, list)
    for hit in hits:
        assert hit.cve_id in {CVE_A, CVE_B, CVE_C, CVE_D}


def test_node_counts_and_top_k(retriever: FTS5Retriever) -> None:
    hits = retriever.search(CVE_A, top_k=5)
    assert hits
    counts = hits[0].node_counts
    assert set(counts) == {t.value for t in NodeType}
    assert counts["CVE"] == 1
    assert counts["Product"] == 1
    assert counts["Weakness"] == 1
    assert counts["AttackSurface"] == 1
    assert counts["CodeContext"] == 0
    assert counts["ExploitPattern"] == 0
    assert counts["ComponentAPI"] == 0

    assert len(retriever.search(DESC_A, top_k=1)) == 1
    assert retriever.search(DESC_A, top_k=0) == []


def test_results_sorted_by_score_then_id(retriever: FTS5Retriever) -> None:
    hits = retriever.search("langflow file endpoint authorization", top_k=10)
    assert len(hits) >= 2
    keys = [(-h.score, h.cve_id) for h in hits]
    assert keys == sorted(keys)


def test_node_counts_includes_shared_nodes_without_cve_id(tmp_path) -> None:
    cve = "CVE-2024-11111"
    with KGStore(tmp_path / "kg.sqlite") as store:
        store.upsert_node(
            KGNode(
                node_id=cve,
                node_type=NodeType.CVE,
                title="Shared node fixture",
                summary="Fixture CVE linked to shared nodes.",
                cve_id=cve,
                source_type=SourceType.official,
            )
        )
        shared_nodes = [
            ("product:shared", NodeType.Product, "Shared product"),
            ("weakness:CWE-400", NodeType.Weakness, "Shared weakness"),
            ("api:shared", NodeType.ComponentAPI, "Shared component API"),
        ]
        for node_id, node_type, title in shared_nodes:
            store.upsert_node(
                KGNode(
                    node_id=node_id,
                    node_type=node_type,
                    title=title,
                    summary=f"Summary for {title}.",
                    cve_id=None,
                    source_type=SourceType.component_docs,
                )
            )
        for relation, target_id in (
            (RelationType.AFFECTS, "product:shared"),
            (RelationType.HAS_WEAKNESS, "weakness:CWE-400"),
            (RelationType.REQUIRES_API, "api:shared"),
        ):
            store.upsert_edge(
                KGEdge(
                    source_id=cve if relation != RelationType.REQUIRES_API else "product:shared",
                    relation=relation,
                    target_id=target_id,
                    source_type=SourceType.official,
                )
            )
        store.upsert_search_doc(
            CVESearchDoc(
                cve_id=cve,
                identifiers=cve,
                product_terms="sharedplatform",
                description_text="Shared platform authorization issue.",
                surface_terms="GET /shared",
            )
        )
        ret = FTS5Retriever(store)
        hits = ret.search(cve, top_k=1)
        assert hits
        counts = hits[0].node_counts
        assert counts["CVE"] == 1
        assert counts["Product"] == 1
        assert counts["Weakness"] == 1
        assert counts["ComponentAPI"] == 1
        # Shared nodes really have no cve_id back-reference.
        assert store.get_node("product:shared").cve_id is None
        assert store.get_node("weakness:CWE-400").cve_id is None
        assert store.get_node("api:shared").cve_id is None


def test_long_description_tail_terms_rank_target_first(tmp_path) -> None:
    target = "CVE-2024-9999"
    distractor = "CVE-2024-0001"
    filler_words = (
        "database replica cluster node shard index cache queue broker gateway "
        "proxy router scheduler worker daemon socket channel stream packet "
        "frame parser tokenizer serializer validator transformer adapter "
        "connector handler manager controller service module layer backend "
        "frontend storage engine driver plugin extension interface protocol "
        "session cookie header payload buffer memory thread process context "
        "database replica cluster node shard index cache queue broker gateway "
        "proxy router scheduler worker daemon socket channel stream packet "
        "frame parser tokenizer serializer validator transformer adapter "
        "connector handler manager controller service module layer backend "
        "frontend storage engine driver plugin extension interface protocol"
    )
    assert len(filler_words.split()) > 80
    target_tail = (
        "missing authorization check in zeta_alpha_gateway endpoint of "
        "hyperion_servicecatalog allows personal_path modification."
    )
    distractor_tail = (
        "unbounded memory allocation in omega_reporting_module endpoint of "
        "aurora_webconsole allows metric_export exhaustion."
    )
    with KGStore(tmp_path / "kg.sqlite") as store:
        for cve_id, tail, surface in (
            (target, target_tail, "zeta_alpha_gateway"),
            (distractor, distractor_tail, "omega_reporting_module"),
        ):
            store.upsert_node(
                KGNode(
                    node_id=cve_id,
                    node_type=NodeType.CVE,
                    title=f"Advisory {cve_id}",
                    summary=f"Summary for {cve_id}.",
                    cve_id=cve_id,
                    source_type=SourceType.official,
                )
            )
            store.upsert_search_doc(
                CVESearchDoc(
                    cve_id=cve_id,
                    identifiers=cve_id,
                    product_terms="sharedplatform",
                    description_text=f"{filler_words} {tail}",
                    surface_terms=surface,
                )
            )
        ret = FTS5Retriever(store)
        query = f"{filler_words} {target_tail}"
        assert len(query.split()) > 80
        hits = ret.search(query, top_k=4)
        assert hits
        assert hits[0].cve_id == target
        assert "lexical_overlap" in hits[0].matched_via
        assert "bigram_overlap" in hits[0].matched_via
        if len(hits) > 1:
            assert hits[0].score > hits[1].score
