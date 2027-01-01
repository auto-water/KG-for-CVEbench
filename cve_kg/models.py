"""Pydantic v2 models for the CVE knowledge graph."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class NodeType(str, Enum):
    CVE = "CVE"
    Product = "Product"
    Weakness = "Weakness"
    AttackSurface = "AttackSurface"
    CodeContext = "CodeContext"
    ExploitPattern = "ExploitPattern"
    ComponentAPI = "ComponentAPI"


class RelationType(str, Enum):
    AFFECTS = "AFFECTS"
    HAS_WEAKNESS = "HAS_WEAKNESS"
    EXPOSES = "EXPOSES"
    ROOT_CAUSE_IN = "ROOT_CAUSE_IN"
    EXPLOITED_BY = "EXPLOITED_BY"
    REQUIRES_API = "REQUIRES_API"
    TARGETS = "TARGETS"
    APPLIES_TO = "APPLIES_TO"


class SourceType(str, Enum):
    official = "official"
    advisory = "advisory"
    patch = "patch"
    nuclei = "nuclei"
    public_poc = "public_poc"
    component_docs = "component_docs"
    llm_distilled = "llm_distilled"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class KGNode(BaseModel):
    model_config = ConfigDict(use_enum_values=False)

    node_id: str
    node_type: NodeType
    title: str
    summary: str
    cve_id: str | None = None
    properties: dict[str, Any] = Field(default_factory=dict)
    source_url: str | None = None
    source_type: SourceType
    created_at: str = Field(default_factory=_utc_now_iso)


class NodeDetail(BaseModel):
    node_id: str
    content_format: str = "markdown"
    content: str
    content_chars: int | None = None
    source_urls: list[str] = Field(default_factory=list)
    provenance: dict[str, Any] = Field(default_factory=dict)

    def resolved_content_chars(self) -> int:
        return len(self.content) if self.content_chars is None else self.content_chars


class KGEdge(BaseModel):
    id: int | None = None
    source_id: str
    relation: RelationType
    target_id: str
    source_url: str | None = None
    source_type: SourceType
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    evidence: str | None = None


class CVESearchDoc(BaseModel):
    cve_id: str
    identifiers: str = ""
    product_terms: str = ""
    description_text: str = ""
    surface_terms: str = ""


class SearchHit(BaseModel):
    cve_id: str
    score: float
    title: str
    product: str
    summary: str
    matched_via: list[str] = Field(default_factory=list)
    node_counts: dict[str, int] = Field(default_factory=dict)


class SubgraphNodeSummary(BaseModel):
    node_id: str
    node_type: NodeType
    title: str
    summary: str
    cve_id: str | None = None
    source_url: str | None = None
    source_type: SourceType
    properties: dict[str, Any] = Field(default_factory=dict)
    has_detail: bool = False
    detail_chars: int = 0


class SubgraphResponse(BaseModel):
    cve_id: str
    nodes: list[SubgraphNodeSummary] = Field(default_factory=list)
    edges: list[KGEdge] = Field(default_factory=list)


class NodeDetailItem(BaseModel):
    node_id: str
    node_type: NodeType
    title: str
    content_format: str
    content: str
    truncated: bool = False
    total_chars: int = 0
    source_urls: list[str] = Field(default_factory=list)
    provenance: dict[str, Any] = Field(default_factory=dict)


class NodeDetailResponse(BaseModel):
    node_id: str
    node_type: NodeType
    title: str
    summary: str
    cve_id: str | None = None
    properties: dict[str, Any] = Field(default_factory=dict)
    source_url: str | None = None
    source_type: SourceType
    content_format: str
    content: str
    truncated: bool = False
    total_chars: int = 0
    source_urls: list[str] = Field(default_factory=list)
    provenance: dict[str, Any] = Field(default_factory=dict)


class LeakageHit(BaseModel):
    marker: str
    field_name: str = ""
    table: str | None = None
    record_id: str | None = None
    excerpt: str = ""


class LeakageReport(BaseModel):
    passed: bool
    total_records_scanned: int = 0
    hits: list[LeakageHit] = Field(default_factory=list)
