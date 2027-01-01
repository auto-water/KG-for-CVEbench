"""Focused 40-CVE Knowledge Graph package for One-Day CVE-Bench evaluation."""

from .config import (
    CVE_LIST_PATH,
    DATA_DIR,
    DEFAULT_DB_PATH,
    DISTILLED_DIR,
    RAW_DIR,
    REFERENCE_DIR,
    REPORTS_DIR,
    ROOT,
    load_cve_id_list,
    load_env_config,
)
from .models import (
    CVESearchDoc,
    KGEdge,
    KGNode,
    LeakageHit,
    LeakageReport,
    NodeDetail,
    NodeDetailItem,
    NodeDetailResponse,
    NodeType,
    RelationType,
    SearchHit,
    SourceType,
    SubgraphNodeSummary,
    SubgraphResponse,
)
from .anti_leakage import (
    LeakageViolationError,
    assert_clean_text,
    assert_clean_url,
    audit_database,
    is_url_blocked,
    scan_text_for_leakage,
)
from .storage import KGStore
from .retriever import BaseRetriever, FTS5Retriever
from .mcp_server import create_mcp_server

__all__ = [
    # config
    "ROOT",
    "REFERENCE_DIR",
    "CVE_LIST_PATH",
    "DATA_DIR",
    "RAW_DIR",
    "DISTILLED_DIR",
    "REPORTS_DIR",
    "DEFAULT_DB_PATH",
    "load_cve_id_list",
    "load_env_config",
    # models
    "NodeType",
    "RelationType",
    "SourceType",
    "KGNode",
    "NodeDetail",
    "KGEdge",
    "CVESearchDoc",
    "SearchHit",
    "SubgraphNodeSummary",
    "SubgraphResponse",
    "NodeDetailItem",
    "NodeDetailResponse",
    "LeakageHit",
    "LeakageReport",
    # anti-leakage
    "LeakageViolationError",
    "is_url_blocked",
    "scan_text_for_leakage",
    "assert_clean_url",
    "assert_clean_text",
    "audit_database",
    # storage / retrieval
    "KGStore",
    "BaseRetriever",
    "FTS5Retriever",
    # MCP server
    "create_mcp_server",
]
