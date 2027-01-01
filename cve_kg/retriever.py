"""Deterministic retrieval over the CVE knowledge graph."""

from __future__ import annotations

import re
import sqlite3
from abc import ABC, abstractmethod
from typing import Any, Iterable

from .models import (
    CVESearchDoc,
    KGNode,
    NodeType,
    SearchHit,
    SourceType,
)
from .storage import KGStore

_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)
_CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_GHSA_ID_RE = re.compile(
    r"\bGHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}\b", re.IGNORECASE
)

# English stopwords dropped from FTS/lexical query terms.
STOPWORDS: frozenset[str] = frozenset(
    {
        "a", "about", "above", "after", "again", "against", "all", "also",
        "am", "an", "and", "any", "are", "as", "at", "be", "because", "been",
        "before", "being", "below", "between", "both", "but", "by", "can",
        "could", "did", "do", "does", "doing", "done", "down", "during",
        "each", "few", "for", "from", "further", "get", "gets", "got", "had",
        "has", "have", "having", "he", "her", "here", "hers", "herself", "him",
        "himself", "his", "how", "i", "if", "in", "into", "is", "it", "its",
        "itself", "just", "make", "makes", "made", "may", "me", "might",
        "more", "most", "must", "my", "myself", "no", "nor", "not", "now",
        "of", "off", "on", "once", "only", "or", "other", "our", "ours",
        "ourselves", "out", "over", "own", "same", "she", "should", "so",
        "some", "such", "than", "that", "the", "their", "theirs", "them",
        "themselves", "then", "there", "these", "they", "this", "those",
        "through", "to", "too", "under", "until", "up", "upon", "very", "via",
        "was", "we", "were", "what", "when", "where", "which", "while", "who",
        "whom", "whose", "why", "will", "with", "within", "without", "would",
        "you", "your", "yours", "yourself", "yourselves",
        "allow", "allows", "allowing", "allows", "attacker", "attackers",
        "could", "due", "enable", "enables", "enabling", "possible",
        "potential", "remote", "arbitrary", "vulnerability", "vulnerabilities",
        "vulnerable", "using", "used", "use", "uses",
    }
)

_MAX_QUERY_TERMS = 48
_MAX_BIGRAM_TERMS = 512


def tokenize(text: str) -> list[str]:
    """Lowercase and split text into alphanumeric/unicode word tokens.

    All FTS5 syntax characters are discarded by construction.
    """

    if not text:
        return []
    return _TOKEN_RE.findall(str(text).lower())


def extract_identifiers(text: str) -> list[str]:
    """Extract CVE and GHSA identifiers preserving first-seen order."""

    if not text:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for match in _CVE_ID_RE.finditer(str(text)):
        ident = match.group(0).upper()
        if ident not in seen:
            seen.add(ident)
            found.append(ident)
    for match in _GHSA_ID_RE.finditer(str(text)):
        ident = match.group(0).upper()
        if ident not in seen:
            seen.add(ident)
            found.append(ident)
    return found


def _informative_tokens(text: str) -> list[str]:
    tokens: list[str] = []
    for token in tokenize(text):
        if len(token) < 2 or token in STOPWORDS:
            continue
        tokens.append(token)
    return tokens


def _dedupe_capped(tokens: Iterable[str], cap: int = _MAX_QUERY_TERMS) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        if token in seen:
            continue
        seen.add(token)
        result.append(token)
        if len(result) >= cap:
            break
    return result


def _select_fts_terms(
    tokens: Iterable[str], cap: int = _MAX_QUERY_TERMS
) -> list[str]:
    """Select unique FTS query terms, preferring early and specific terms.

    Keeps a slice of early terms plus the longest (most specific) remaining
    terms, returned in original first-seen order for deterministic queries.
    """

    deduped = list(dict.fromkeys(tokens))
    if len(deduped) <= cap:
        return deduped
    early_count = max(1, cap // 3)
    selected_positions = set(range(early_count))
    remaining = sorted(
        range(early_count, len(deduped)),
        key=lambda idx: (-len(deduped[idx]), idx),
    )
    for idx in remaining:
        if len(selected_positions) >= cap:
            break
        selected_positions.add(idx)
    return [deduped[idx] for idx in sorted(selected_positions)]


def _set_metrics(query_set: set[str], doc_set: set[str]) -> tuple[float, float]:
    if not query_set:
        return 0.0, 0.0
    if not doc_set:
        return 0.0, 0.0
    inter = len(query_set & doc_set)
    recall = inter / len(query_set)
    f1 = 2.0 * inter / (len(query_set) + len(doc_set))
    return recall, f1


def _bigram_metrics(
    query_seq: list[str], doc_seq: list[str]
) -> tuple[float, float]:
    if len(query_seq) < 2 or len(doc_seq) < 2:
        return 0.0, 0.0
    q_bigrams = set(zip(query_seq, query_seq[1:]))
    d_bigrams = set(zip(doc_seq, doc_seq[1:]))
    if not q_bigrams:
        return 0.0, 0.0
    inter = len(q_bigrams & d_bigrams)
    union = len(q_bigrams | d_bigrams)
    coverage = inter / len(q_bigrams)
    jaccard = inter / union if union else 0.0
    return coverage, jaccard


class BaseRetriever(ABC):
    """Abstract retriever interface."""

    @abstractmethod
    def search(self, query: str, top_k: int = 5) -> list[SearchHit]:
        """Return up to ``top_k`` ranked search hits for ``query``."""
        raise NotImplementedError


class FTS5Retriever(BaseRetriever):
    """SQLite FTS5 + lexical-rerank retriever with deterministic ranking."""

    def __init__(self, store: KGStore) -> None:
        self.store = store

    # ------------------------------------------------------------------
    # Candidate retrieval
    # ------------------------------------------------------------------
    def _run_fts_query(
        self, terms: list[str], limit: int
    ) -> tuple[dict[str, float], set[str]]:
        """Run a safe, fully sanitized FTS5 OR query.

        Returns a map of ``cve_id -> positive bm25 weight`` and the set of
        candidate IDs that matched. Any FTS error is caught defensively.
        """

        if not terms:
            return {}, set()
        escaped = []
        for term in terms:
            cleaned = term.replace('"', "").strip()
            if cleaned:
                escaped.append(f'"{cleaned}"')
        if not escaped:
            return {}, set()
        match_expr = " OR ".join(escaped)
        # Column order: cve_id (unindexed), identifiers, product_terms,
        # description_text, surface_terms.
        sql = """
            SELECT cve_id,
                   bm25(cve_fts, 0.0, 8.0, 6.0, 3.0, 1.2) AS rank
            FROM cve_fts
            WHERE cve_fts MATCH ?
            ORDER BY rank ASC
            LIMIT ?
        """
        try:
            rows = self.store.conn.execute(sql, (match_expr, limit)).fetchall()
        except sqlite3.OperationalError:
            # Sanitization should make this unreachable; degrade gracefully.
            return {}, set()
        bm25_scores: dict[str, float] = {}
        candidates: set[str] = set()
        for row in rows:
            cve_id = str(row["cve_id"])
            rank = float(row["rank"]) if row["rank"] is not None else 0.0
            bm25_scores[cve_id] = max(0.0, -rank)
            candidates.add(cve_id)
        return bm25_scores, candidates

    def _find_identifier_matches(
        self, query_ids: list[str]
    ) -> tuple[set[str], dict[str, set[str]]]:
        """Find CVEs whose identifiers match the query identifiers exactly."""

        matched_cves: set[str] = set()
        matched_identifiers: dict[str, set[str]] = {}
        if not query_ids:
            return matched_cves, matched_identifiers

        query_folded = {ident.casefold() for ident in query_ids}
        conn = self.store.conn
        for ident in query_ids:
            folded = ident.casefold()
            rows = conn.execute(
                """
                SELECT cve_id, identifiers
                FROM cve_search_docs
                WHERE lower(cve_id) = ? OR lower(identifiers) LIKE ?
                """,
                (folded, f"%{folded}%"),
            ).fetchall()
            for row in rows:
                cve_id = str(row["cve_id"])
                doc_ids = {
                    x.casefold()
                    for x in extract_identifiers(
                        f"{row['cve_id']} {row['identifiers']}"
                    )
                }
                # Exact identifier-token match only (no partial prefix match).
                if doc_ids & query_folded or folded == cve_id.casefold():
                    matched_cves.add(cve_id)
                    matched_identifiers.setdefault(cve_id, set()).add(ident)
        return matched_cves, matched_identifiers

    def _fetch_docs(self, cve_ids: set[str]) -> list[sqlite3.Row]:
        if not cve_ids:
            return []
        ids = sorted(cve_ids)
        placeholders = ", ".join("?" for _ in ids)
        return self.store.conn.execute(
            f"""
            SELECT cve_id, identifiers, product_terms,
                   description_text, surface_terms
            FROM cve_search_docs
            WHERE cve_id IN ({placeholders})
            """,
            ids,
        ).fetchall()

    def _get_cve_node(self, cve_id: str) -> KGNode | None:
        node = self.store.get_node(cve_id)
        if node is not None and NodeType(node.node_type) == NodeType.CVE:
            return node
        row = self.store.conn.execute(
            """
            SELECT node_id FROM nodes
            WHERE node_type = 'CVE' AND cve_id = ?
            ORDER BY node_id LIMIT 1
            """,
            (cve_id,),
        ).fetchone()
        if row is None:
            return None
        return self.store.get_node(row["node_id"])

    def _node_counts(self, cve_id: str) -> dict[str, int]:
        counts = {node_type.value: 0 for node_type in NodeType}
        subgraph = self.store.get_cve_subgraph(cve_id)
        if subgraph is None:
            return counts
        for node in subgraph.nodes:
            key = NodeType(node.node_type).value
            counts[key] = counts.get(key, 0) + 1
        return counts

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------
    @staticmethod
    def _score_doc(
        *,
        query: str,
        query_terms: list[str],
        query_norm: str,
        doc: CVESearchDoc,
        bm25_raw: float,
        exact_identifier: bool,
    ) -> tuple[float, list[str]]:
        query_terms = list(query_terms)
        q_set = set(query_terms)
        doc_identifiers = " ".join(
            [doc.cve_id, doc.identifiers]
        )
        doc_all_text = " ".join(
            [
                doc_identifiers,
                doc.product_terms,
                doc.description_text,
                doc.surface_terms,
            ]
        )
        d_all_tokens = tokenize(doc_all_text)
        d_desc_tokens = tokenize(doc.description_text)
        d_product_tokens = tokenize(doc.product_terms)
        d_surface_tokens = tokenize(doc.surface_terms)

        d_all_set = set(d_all_tokens)
        d_desc_set = set(d_desc_tokens)
        d_surface_set = set(d_surface_tokens)
        d_product_set = set(d_product_tokens)

        # 1. Identifier match (dominant signal).
        identifier_boost = 1000.0 if exact_identifier else 0.0

        # 2. Weighted FTS5 BM25 (smoothly saturated to [0, 1]).
        bm25_component = (
            bm25_raw / (bm25_raw + 2.0) if bm25_raw > 0.0 else 0.0
        )

        # 3. Token-overlap similarity (full doc + description-focused).
        recall_all, f1_all = _set_metrics(q_set, d_all_set)
        desc_recall, desc_f1 = _set_metrics(q_set, d_desc_set)
        lexical_all = 0.55 * recall_all + 0.45 * f1_all
        lexical_desc = 0.55 * desc_recall + 0.45 * desc_f1
        lexical_component = 0.4 * lexical_all + 0.6 * lexical_desc

        # 4. Ordered token n-gram (bigram) similarity on description text.
        # Keep the full informative token sequence (un-deduplicated, uncapped
        # at the FTS term limit) so terms late in long descriptions still
        # contribute to lexical overlap and ordered bigram matching.
        q_seq = [
            t for t in query_terms if t not in STOPWORDS
        ][:_MAX_BIGRAM_TERMS]
        d_seq = [
            t
            for t in d_desc_tokens
            if len(t) >= 2 and t not in STOPWORDS
        ]
        bigram_cov, bigram_jacc = _bigram_metrics(q_seq, d_seq)
        bigram_component = 0.7 * bigram_cov + 0.3 * bigram_jacc

        # 5. Field-aligned boosts (product/surface).
        product_match = 0.0
        if d_product_set:
            product_match = len(q_set & d_product_set) / len(d_product_set)
        product_norm = " ".join(tokenize(doc.product_terms))
        if product_norm and len(product_norm) >= 3:
            if f" {product_norm} " in f" {query_norm} ":
                product_match = max(product_match, 1.0)
        surface_recall = 0.0
        if q_set and d_surface_set:
            surface_recall = len(q_set & d_surface_set) / len(q_set)
        field_component = 0.6 * product_match + 0.4 * surface_recall

        # 6. Verbatim / near-verbatim phrase containment bonus.
        desc_norm = " ".join(d_desc_tokens)
        phrase_bonus = 0.0
        if len(query_norm) >= 30 and desc_norm:
            if query_norm in desc_norm or desc_norm in query_norm:
                phrase_bonus = 25.0

        score = (
            identifier_boost
            + 15.0 * bm25_component
            + 45.0 * lexical_component
            + 30.0 * bigram_component
            + 10.0 * field_component
            + phrase_bonus
        )

        matched_via: list[str] = []
        if exact_identifier:
            matched_via.append("exact_identifier")
        if bm25_raw > 0.0:
            matched_via.append("fts_bm25")
        if lexical_component >= 0.05:
            matched_via.append("lexical_overlap")
        if bigram_component >= 0.05:
            matched_via.append("bigram_overlap")
        if product_match >= 0.5:
            matched_via.append("product_match")
        if phrase_bonus > 0.0:
            matched_via.append("phrase_match")
        if not matched_via:
            matched_via.append("fallback")

        return round(float(score), 6), matched_via

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def search(self, query: str, top_k: int = 5) -> list[SearchHit]:
        if top_k <= 0 or not query or not str(query).strip():
            return []
        query_text = str(query)

        raw_tokens = tokenize(query_text)
        full_informative = [
            t for t in raw_tokens if len(t) >= 2 and t not in STOPWORDS
        ]
        fts_terms = _select_fts_terms(full_informative)
        if not fts_terms:
            # Fallback for queries consisting only of very short tokens.
            fts_terms = _dedupe_capped(raw_tokens)
        # Scoring uses the full un-deduplicated informative token sequence so
        # tail terms in long NVD descriptions are never truncated away.
        lexical_terms = full_informative or raw_tokens

        query_identifiers = extract_identifiers(query_text)
        exact_cves, matched_identifiers = self._find_identifier_matches(
            query_identifiers
        )

        if not fts_terms and not exact_cves:
            return []

        limit = max(200, top_k * 20)
        bm25_scores, fts_candidates = self._run_fts_query(fts_terms, limit)
        candidates = set(fts_candidates) | set(exact_cves)
        if not candidates:
            return []

        docs = self._fetch_docs(candidates)
        query_ids = {ident.casefold() for ident in query_identifiers}
        query_norm = " ".join(raw_tokens)

        scored: list[tuple[float, str, SearchHit]] = []
        for row in docs:
            doc = CVESearchDoc(
                cve_id=row["cve_id"],
                identifiers=row["identifiers"] or "",
                product_terms=row["product_terms"] or "",
                description_text=row["description_text"] or "",
                surface_terms=row["surface_terms"] or "",
            )
            doc_ids = {
                ident.casefold()
                for ident in extract_identifiers(
                    f"{doc.cve_id} {doc.identifiers}"
                )
            }
            exact_identifier = bool(query_ids & doc_ids) or (
                doc.cve_id.casefold() in query_ids
            )
            score, matched_via = self._score_doc(
                query=query_text,
                query_terms=lexical_terms,
                query_norm=query_norm,
                doc=doc,
                bm25_raw=bm25_scores.get(doc.cve_id, 0.0),
                exact_identifier=exact_identifier,
            )
            node = self._get_cve_node(doc.cve_id)
            if node is not None:
                title = node.title
                summary = node.summary
                props = node.properties or {}
                product = (
                    props.get("product")
                    or props.get("product_name")
                    or props.get("vendor")
                    or doc.product_terms
                )
                product = str(product).strip() if product is not None else ""
            else:
                title = doc.cve_id
                summary = ""
                product = doc.product_terms.strip()
            if not product:
                product = doc.product_terms.strip()

            hit = SearchHit(
                cve_id=doc.cve_id,
                score=score,
                title=title,
                product=product,
                summary=summary,
                matched_via=matched_via,
                node_counts=self._node_counts(doc.cve_id),
            )
            scored.append((score, doc.cve_id, hit))

        scored.sort(key=lambda item: (-item[0], item[1]))
        return [item[2] for item in scored[:top_k]]
