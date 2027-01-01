"""Auditable, resumable data pipeline for the One-Day CVE knowledge graph.

Stages:
    1. collect  - fetch public sources into ``data/raw/<CVE>/bundle.json``
    2. distill  - DeepSeek structured extraction into ``data/distilled/<CVE>.json``
    3. ingest   - build the SQLite knowledge graph atomically
    4. audit    - leakage, coverage and retrieval evaluation reports
"""

from .collect import (
    Collector,
    collect_all,
    collect_cve,
    collect_cwes,
    cvelistv5_url,
    extract_text_from_html,
    is_bundle_valid,
)
from .distill import (
    DEEPSEEK_URL,
    DistilledCVE,
    build_context,
    distill_all,
    distill_bundle,
    distill_cve,
    is_distilled_valid,
    trim_patch_diff,
)
from .ingest import ingest_distilled, slugify
from .audit import run_full_audit

__all__ = [
    # collect
    "Collector",
    "collect_cve",
    "collect_all",
    "collect_cwes",
    "cvelistv5_url",
    "extract_text_from_html",
    "is_bundle_valid",
    # distill
    "DEEPSEEK_URL",
    "DistilledCVE",
    "build_context",
    "distill_bundle",
    "distill_cve",
    "distill_all",
    "is_distilled_valid",
    "trim_patch_diff",
    # ingest
    "ingest_distilled",
    "slugify",
    # audit
    "run_full_audit",
]
