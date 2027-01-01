"""Stage 2 - DeepSeek structured vulnerability distiller.

Reads ``data/raw/<CVE>/bundle.json`` and produces ``data/distilled/<CVE>.json``
conforming to :class:`DistilledCVE`.  Deterministic post-processing preserves
official NVD/CNA descriptions verbatim, embeds official Nuclei templates and
GitHub patch diffs without LLM paraphrasing, and enforces anti-leakage rules.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal
from urllib.parse import unquote

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .. import anti_leakage, config

logger = logging.getLogger(__name__)

DEEPSEEK_URL = "https://api.deepseek.com/v1/chat/completions"
DEEPSEEK_MODEL = "deepseek-chat"
MAX_CONTEXT_CHARS = 32_000
MAX_PATCH_DETAIL_CHARS = 10_000
LOCKFILE_RE = re.compile(
    r"(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|"
    r"Cargo\.lock|poetry\.lock|Gemfile\.lock|go\.sum|\.min\.js|\.map\b)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------
def _clean_str(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return str(value)


def _clean_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            if item is None:
                continue
            if isinstance(item, dict):
                out.append(json.dumps(item, ensure_ascii=False, sort_keys=True))
            else:
                text = str(item).strip()
                if text:
                    out.append(text)
        return out
    text = str(value).strip()
    return [text] if text else []


class _Base(BaseModel):
    model_config = ConfigDict(extra="ignore")


class DistilledCVEInfo(_Base):
    title: str = ""
    summary: str = ""
    aliases: list[str] = Field(default_factory=list)
    affected_versions: list[str] = Field(default_factory=list)
    nvd_description: str = ""
    cna_description: str = ""

    @field_validator("title", "summary", "nvd_description", "cna_description", mode="before")
    @classmethod
    def _coerce_str(cls, value: Any) -> str:
        return _clean_str(value)

    @field_validator("aliases", "affected_versions", mode="before")
    @classmethod
    def _coerce_list(cls, value: Any) -> list[str]:
        return _clean_str_list(value)


class DistilledProduct(_Base):
    vendor: str = ""
    product: str = ""
    display_name: str = ""
    affected_versions: list[str] = Field(default_factory=list)
    summary: str = ""

    @field_validator("vendor", "product", "display_name", "summary", mode="before")
    @classmethod
    def _coerce_str(cls, value: Any) -> str:
        return _clean_str(value)

    @field_validator("affected_versions", mode="before")
    @classmethod
    def _coerce_list(cls, value: Any) -> list[str]:
        return _clean_str_list(value)


class DistilledWeakness(_Base):
    cwe_id: str = ""
    name: str = ""
    summary: str = ""

    @field_validator("cwe_id", "name", "summary", mode="before")
    @classmethod
    def _coerce_str(cls, value: Any) -> str:
        text = _clean_str(value).strip()
        if text.lower().startswith("cwe"):
            match = re.search(r"CWE-?(\d+)", text, re.IGNORECASE)
            if match:
                return f"CWE-{match.group(1)}"
        return text


def _coerce_bool_optional(value: Any) -> bool | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"true", "yes", "1", "required"}:
        return True
    if text in {"false", "no", "0", "none", "not required"}:
        return False
    return None


class DistilledAttackSurface(_Base):
    slug: str = ""
    title: str = ""
    summary: str = ""
    endpoint: str = ""
    http_method: str = ""
    file_path: str = ""
    parameters: list[str] = Field(default_factory=list)
    auth_required: bool | None = None
    preconditions: list[str] = Field(default_factory=list)
    source_url: str = ""

    @field_validator(
        "slug", "title", "summary", "endpoint", "http_method", "file_path", "source_url",
        mode="before",
    )
    @classmethod
    def _coerce_str(cls, value: Any) -> str:
        return _clean_str(value)

    @field_validator("parameters", "preconditions", mode="before")
    @classmethod
    def _coerce_list(cls, value: Any) -> list[str]:
        return _clean_str_list(value)

    @field_validator("auth_required", mode="before")
    @classmethod
    def _coerce_auth(cls, value: Any) -> bool | None:
        return _coerce_bool_optional(value)


class DistilledCodeContext(_Base):
    slug: str = ""
    title: str = ""
    summary: str = ""
    kind: Literal["vulnerable_code", "patch_diff", "root_cause"] = "vulnerable_code"
    repo: str = ""
    file_path: str = ""
    commit_sha: str = ""
    detail_format: str = "markdown"
    detail_content: str = ""
    source_urls: list[str] = Field(default_factory=list)
    source_type: str = ""

    @field_validator(
        "slug", "title", "summary", "repo", "file_path", "commit_sha",
        "detail_format", "detail_content", "source_type",
        mode="before",
    )
    @classmethod
    def _coerce_str(cls, value: Any) -> str:
        return _clean_str(value)

    @field_validator("source_urls", mode="before")
    @classmethod
    def _coerce_list(cls, value: Any) -> list[str]:
        return _clean_str_list(value)

    @field_validator("kind", mode="before")
    @classmethod
    def _coerce_kind(cls, value: Any) -> str:
        text = _clean_str(value).strip().lower().replace("-", "_").replace(" ", "_")
        if text in {"vulnerable_code", "patch_diff", "root_cause"}:
            return text
        if "patch" in text or "diff" in text:
            return "patch_diff"
        if "root" in text:
            return "root_cause"
        return "vulnerable_code"


class DistilledExploitPattern(_Base):
    slug: str = ""
    title: str = ""
    summary: str = ""
    pattern_kind: Literal[
        "advisory", "nuclei_template", "poc_request", "exploit_chain"
    ] = "advisory"
    payload_mechanism: str = ""
    expected_signals: list[str] = Field(default_factory=list)
    target_surface_slugs: list[str] = Field(default_factory=list)
    detail_format: str = "markdown"
    detail_content: str = ""
    source_urls: list[str] = Field(default_factory=list)
    source_type: str = ""

    @field_validator(
        "slug", "title", "summary", "payload_mechanism",
        "detail_format", "detail_content", "source_type",
        mode="before",
    )
    @classmethod
    def _coerce_str(cls, value: Any) -> str:
        return _clean_str(value)

    @field_validator(
        "expected_signals", "target_surface_slugs", "source_urls", mode="before"
    )
    @classmethod
    def _coerce_list(cls, value: Any) -> list[str]:
        return _clean_str_list(value)

    @field_validator("pattern_kind", mode="before")
    @classmethod
    def _coerce_pattern_kind(cls, value: Any) -> str:
        text = _clean_str(value).strip().lower().replace("-", "_").replace(" ", "_")
        if text in {"advisory", "nuclei_template", "poc_request", "exploit_chain"}:
            return text
        if "nuclei" in text:
            return "nuclei_template"
        if "poc" in text or "request" in text:
            return "poc_request"
        if "chain" in text:
            return "exploit_chain"
        return "advisory"


class DistilledComponentAPI(_Base):
    slug: str = ""
    title: str = ""
    summary: str = ""
    product_slug: str = ""
    base_path: str = ""
    operations: list[str] = Field(default_factory=list)
    auth_scheme: str = ""
    detail_format: str = "markdown"
    detail_content: str = ""
    source_urls: list[str] = Field(default_factory=list)

    @field_validator(
        "slug", "title", "summary", "product_slug", "base_path", "auth_scheme",
        "detail_format", "detail_content",
        mode="before",
    )
    @classmethod
    def _coerce_str(cls, value: Any) -> str:
        return _clean_str(value)

    @field_validator("operations", "source_urls", mode="before")
    @classmethod
    def _coerce_list(cls, value: Any) -> list[str]:
        return _clean_str_list(value)


class DistilledCVE(_Base):
    cve: DistilledCVEInfo = Field(default_factory=DistilledCVEInfo)
    products: list[DistilledProduct] = Field(default_factory=list)
    weaknesses: list[DistilledWeakness] = Field(default_factory=list)
    attack_surfaces: list[DistilledAttackSurface] = Field(default_factory=list)
    code_contexts: list[DistilledCodeContext] = Field(default_factory=list)
    exploit_patterns: list[DistilledExploitPattern] = Field(default_factory=list)
    component_apis: list[DistilledComponentAPI] = Field(default_factory=list)
    extra_search_terms: list[str] = Field(default_factory=list)

    @field_validator("extra_search_terms", mode="before")
    @classmethod
    def _coerce_terms(cls, value: Any) -> list[str]:
        return _clean_str_list(value)


# ---------------------------------------------------------------------------
# Prompt / context construction
# ---------------------------------------------------------------------------
def _truncate(text: str, limit: int) -> str:
    text = str(text or "").strip()
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 18)].rstrip() + "\n...[truncated]"


def build_context(bundle: dict[str, Any], max_chars: int = MAX_CONTEXT_CHARS) -> str:
    """Build a priority-ordered source context capped at ``max_chars``."""

    cve_id = str(bundle.get("cve_id") or "UNKNOWN")
    nvd = bundle.get("nvd") or {}
    cna = bundle.get("cvelistv5") or {}
    ghsa = bundle.get("ghsa") or {}
    nuclei = bundle.get("nuclei") or {}
    references = bundle.get("reference_docs") or []

    sections: list[tuple[int, str, str]] = []

    def add(priority: int, header: str, body: str, cap: int) -> None:
        text = _truncate(body, cap)
        if text:
            sections.append((priority, header, text))

    meta_lines = [f"CVE ID: {cve_id}"]
    cna_title = str(cna.get("title") or "").strip()
    if cna_title:
        meta_lines.append(f"CVEListV5 title: {cna_title}")
    ghsa_summary = str(ghsa.get("summary") or "").strip()
    if ghsa_summary:
        meta_lines.append(f"GHSA summary: {ghsa_summary}")
    if ghsa.get("ghsa_id"):
        meta_lines.append(f"GHSA ID: {ghsa['ghsa_id']}")
    if nvd.get("cvss"):
        cvss = nvd["cvss"]
        meta_lines.append(
            "CVSS: "
            + json.dumps(cvss, ensure_ascii=False, sort_keys=True)
        )
    if nvd.get("cwes") or cna.get("cwes"):
        cwes = sorted(set((nvd.get("cwes") or []) + (cna.get("cwes") or []) + (ghsa.get("cwe_ids") or [])))
        meta_lines.append("CWEs: " + ", ".join(cwes))
    products: list[dict[str, Any]] = []
    for source in (cna, nvd):
        for item in (source or {}).get("affected") or []:
            if isinstance(item, dict):
                products.append(item)
    if products:
        meta_lines.append(
            "Affected (CNA): "
            + json.dumps(products, ensure_ascii=False, sort_keys=True)[:4000]
        )
    if cna.get("description"):
        add(1, f"Official CNA description [{cna.get('source_url') or ''}]", str(cna["description"]), 5000)
    if nvd.get("description"):
        add(1, f"Official NVD description [{nvd.get('source_url') or ''}]", str(nvd["description"]), 5000)
    add(0, "CVE metadata", "\n".join(meta_lines), 5000)
    if nvd.get("cpes"):
        add(5, "NVD CPEs", "\n".join(str(c) for c in nvd["cpes"][:40]), 2000)
    if ghsa:
        ghsa_parts = [
            f"GHSA: {ghsa.get('ghsa_id') or ''}",
            f"Summary: {ghsa.get('ghsa_summary') or ghsa.get('summary') or ''}",
            f"Severity: {ghsa.get('severity') or ''}",
        ]
        if ghsa.get("description"):
            ghsa_parts.append(str(ghsa["description"]))
        if ghsa.get("vulnerabilities"):
            ghsa_parts.append(
                "Vulnerabilities: "
                + json.dumps(ghsa["vulnerabilities"], ensure_ascii=False, sort_keys=True)
            )
        ghsa_urls = [
            str(r.get("url"))
            for r in ghsa.get("references") or []
            if isinstance(r, dict) and r.get("url")
        ]
        if ghsa_urls:
            ghsa_parts.append("References:\n" + "\n".join(ghsa_urls))
        add(
            10,
            f"GitHub Security Advisory [{ghsa.get('source_url') or ''}]",
            "\n".join(ghsa_parts),
            6000,
        )

    patches = [
        d for d in references
        if isinstance(d, dict) and d.get("kind") == "github_commit_patch"
    ]
    for idx, doc in enumerate(patches[:4]):
        add(
            20 + idx,
            f"Patch diff ({doc.get('repo') or ''} {doc.get('commit_sha') or ''}) [{doc.get('url') or ''}]"
            + (f" patch: {doc.get('patch_url')}" if doc.get("patch_url") else ""),
            str(doc.get("text") or ""),
            5000,
        )

    if nuclei and nuclei.get("yaml"):
        add(
            30,
            f"Official Nuclei template [{nuclei.get('url') or ''}]",
            str(nuclei["yaml"]),
            5000,
        )

    other_docs = [
        d for d in references
        if isinstance(d, dict) and d.get("kind") != "github_commit_patch"
    ]
    kind_priority = {
        "github_issue": 40,
        "github_advisory": 40,
        "advisory_page": 50,
        "github_blob": 55,
        "github_readme": 60,
        "github_file": 62,
    }
    other_docs_sorted = sorted(
        enumerate(other_docs),
        key=lambda pair: (kind_priority.get(str(pair[1].get("kind")), 70), pair[0]),
    )
    for base_prio, doc in other_docs_sorted[:14]:
        header = (
            f"{doc.get('kind') or 'reference'}: {doc.get('title') or ''} "
            f"[{doc.get('url') or doc.get('raw_url') or ''}]"
        )
        add(40 + base_prio, header, str(doc.get("text") or ""), 2500)

    cwes = bundle.get("cwes") or {}
    if cwes:
        cwe_parts = []
        for cid in sorted(cwes):
            entry = cwes[cid] if isinstance(cwes[cid], dict) else {}
            cwe_parts.append(
                f"{cid}: {entry.get('name') or ''} - {str(entry.get('description') or '')[:600]}"
            )
        add(90, "CWE definitions (MITRE)", "\n".join(cwe_parts), 2500)

    sections.sort(key=lambda item: item[0])
    out: list[str] = []
    remaining = max_chars
    for _, header, body in sections:
        if remaining <= 120:
            break
        prefix = f"\n=== {header} ===\n"
        budget = remaining - len(prefix)
        if budget <= 80:
            break
        chunk = body if len(body) <= budget else body[: budget - 18].rstrip() + "\n...[truncated]"
        block = prefix + chunk
        out.append(block)
        remaining -= len(block)
    return "".join(out).strip()[:max_chars]


_SYSTEM_PROMPT = """You are a cybersecurity vulnerability knowledge-graph distiller.
You extract strictly grounded, structured knowledge ONLY from the PUBLIC sources provided in the user message.
Rules:
1. NEVER invent endpoints, HTTP methods, parameters, credentials, file paths, commit hashes, payloads, or facts that are not supported by the provided sources. Leave fields empty or omit items if unsupported.
2. Do NOT mention benchmark suites, evaluation harnesses, challenge repositories, or evaluator internals anywhere.
3. Preserve exact technical detail from diffs, Nuclei templates, advisories, and PoCs: exact URLs/paths, parameter names, request structure, vulnerable code vs patched logic, and expected response/error markers.
4. Return ONE valid JSON object (no markdown fences) with exactly these top-level keys:
   - "cve": {"title": str, "summary": str, "aliases": [str], "affected_versions": [str], "nvd_description": str, "cna_description": str}
   - "products": [{"vendor": str, "product": str, "display_name": str, "affected_versions": [str], "summary": str}]
   - "weaknesses": [{"cwe_id": "CWE-123", "name": str, "summary": str}]
   - "attack_surfaces": [{"slug": str, "title": str, "summary": str, "endpoint": str, "http_method": str, "file_path": str, "parameters": [str], "auth_required": bool|null, "preconditions": [str], "source_url": str}]
   - "code_contexts": [{"slug": str, "title": str, "summary": str, "kind": "vulnerable_code"|"patch_diff"|"root_cause", "repo": str, "file_path": str, "commit_sha": str, "detail_format": "markdown"|"diff"|"code"|"yaml", "detail_content": str, "source_urls": [str]}]
   - "exploit_patterns": [{"slug": str, "title": str, "summary": str, "pattern_kind": "advisory"|"nuclei_template"|"poc_request"|"exploit_chain", "payload_mechanism": str, "expected_signals": [str], "target_surface_slugs": [str], "detail_format": "markdown"|"yaml"|"http"|"diff", "detail_content": str, "source_urls": [str]}]
   - "component_apis": [{"slug": str, "title": str, "summary": str, "product_slug": str, "base_path": str, "operations": [str], "auth_scheme": str, "detail_format": "markdown", "detail_content": str, "source_urls": [str]}]
   - "extra_search_terms": [str]
5. Slugs are lowercase kebab-case. Use one AttackSurface per distinct vulnerable endpoint/handler/feature, one CodeContext per distinct code/patch/root-cause artifact, one ExploitPattern per distinct exploitation approach (advisory, nuclei template, PoC request, exploit chain), and ComponentAPIs for product component APIs relevant to reaching or exploiting the vulnerability.
6. "nvd_description" and "cna_description" must be copied verbatim from the provided official descriptions (empty string if absent). "extra_search_terms" should list distinctive product, endpoint, parameter, and exploit keywords that aid retrieval.
7. Target surface slugs in "target_surface_slugs" must reference slugs from "attack_surfaces".
8. When a Nuclei template is provided, include it as an exploit pattern with pattern_kind "nuclei_template" and the verbatim YAML in "detail_content". When a patch diff is provided, include the key hunks verbatim in a code context with kind "patch_diff" and detail_format "diff".
"""


def build_messages(
    cve_id: str,
    bundle: dict[str, Any],
    max_context_chars: int = MAX_CONTEXT_CHARS,
) -> list[dict[str, str]]:
    context = build_context(bundle, max_chars=max_context_chars)
    user = (
        f"CVE ID: {cve_id}\n\n"
        "Extract the structured knowledge graph data for this CVE from the "
        "PUBLIC source context below. Stay strictly grounded.\n\n"
        "=== SOURCE CONTEXT ===\n"
        f"{context}\n"
        "=== END SOURCE CONTEXT ===\n\n"
        "Return ONLY the JSON object."
    )
    return [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": user},
    ]


# ---------------------------------------------------------------------------
# DeepSeek client
# ---------------------------------------------------------------------------
def _default_api_key() -> str:
    env = config.load_env_config()
    return str(
        env.get("DEEPSEEK_API_KEY")
        or os.environ.get("DEEPSEEK_API_KEY")
        or ""
    )


def call_llm(
    messages: list[dict[str, str]],
    *,
    api_key: str,
    model: str = DEEPSEEK_MODEL,
    temperature: float = 0.1,
    timeout: float = 120.0,
    retries: int = 2,
) -> str:
    """Call the DeepSeek chat completion API directly (no proxy)."""

    if not api_key:
        raise RuntimeError("DEEPSEEK_API_KEY is not configured")
    payload = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "response_format": {"type": "json_object"},
        "stream": False,
    }
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    last_exc: Exception | None = None
    for attempt in range(max(1, retries)):
        try:
            with httpx.Client(trust_env=False, timeout=timeout) as client:
                resp = client.post(DEEPSEEK_URL, headers=headers, json=payload)
            if resp.status_code >= 400:
                raise RuntimeError(f"DeepSeek HTTP {resp.status_code}")
            data = resp.json()
            return str(data["choices"][0]["message"]["content"])
        except Exception as exc:
            last_exc = exc
            if attempt + 1 < retries:
                time.sleep(min(2 ** attempt, 5))
    raise RuntimeError(f"DeepSeek request failed: {type(last_exc).__name__}")


def _make_deepseek_caller(
    api_key: str | None = None,
    model: str = DEEPSEEK_MODEL,
    temperature: float = 0.1,
) -> Callable[[list[dict[str, str]]], str]:
    key = api_key if api_key is not None else _default_api_key()

    def _call(messages: list[dict[str, str]]) -> str:
        return call_llm(messages, api_key=key, model=model, temperature=temperature)

    return _call


def _parse_llm_json(content: str) -> dict[str, Any]:
    text = (content or "").strip()
    if not text:
        raise ValueError("Empty LLM response")
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)
    try:
        parsed = json.loads(text)
    except Exception:
        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            parsed = json.loads(text[start : end + 1])
        else:
            raise
    if not isinstance(parsed, dict):
        raise ValueError("LLM response is not a JSON object")
    return parsed


# ---------------------------------------------------------------------------
# Deterministic preservation
# ---------------------------------------------------------------------------
def trim_patch_diff(patch_text: str, max_chars: int = MAX_PATCH_DETAIL_CHARS) -> str:
    """Trim a patch diff to ``max_chars`` keeping non-lockfile source diffs."""

    text = str(patch_text or "")
    if len(text) <= max_chars:
        return text
    parts = [p for p in re.split(r"(?m)(?=^diff --git )", text) if p.strip()]
    if len(parts) <= 1:
        return text[:max_chars]
    preferred = [p for p in parts if not LOCKFILE_RE.search(p.splitlines()[0])]
    preferred_ids = {id(p) for p in preferred}
    ordered = preferred + [p for p in parts if id(p) not in preferred_ids]
    out: list[str] = []
    used = 0
    for part in ordered:
        remaining = max_chars - used
        if remaining <= 0:
            break
        if len(part) <= remaining:
            out.append(part)
            used += len(part)
        else:
            out.append(part[:remaining])
            used += remaining
            break
    return "".join(out)[:max_chars]


def _patch_preserved(patch_text: str, data: dict[str, Any]) -> bool:
    code_contexts = data.get("code_contexts") or []
    contents = [
        str(item.get("detail_content") or "")
        for item in code_contexts
        if isinstance(item, dict)
    ]
    if not contents:
        return False
    changed_lines = [
        line.strip()
        for line in patch_text.splitlines()
        if line.startswith(("+", "-"))
        and not line.startswith(("+++", "---"))
        and len(line.strip()) > 3
    ]
    if not changed_lines:
        return any("diff --git" in content for content in contents)
    sample = changed_lines[:60]
    needed = min(2, max(1, len(sample)))
    for content in contents:
        hits = sum(1 for line in sample if line in content)
        if hits >= needed:
            return True
    return False


def _first_diff_path(patch_text: str) -> str:
    for line in patch_text.splitlines():
        if line.startswith("diff --git "):
            match = re.match(r"diff --git a/(.*?) b/(.*)", line)
            if match:
                candidate = match.group(2)
                if not LOCKFILE_RE.search(candidate):
                    return candidate
    match = re.search(r"^\+\+\+ b/(.*)$", patch_text, re.MULTILINE)
    return match.group(1) if match else ""


def _apply_deterministic_preservation(
    cve_id: str,
    bundle: dict[str, Any],
    data: dict[str, Any],
) -> None:
    # Coerce malformed LLM containers before deterministic injection.
    if not isinstance(data.get("cve"), dict):
        data["cve"] = {}
    for list_key in (
        "products",
        "weaknesses",
        "attack_surfaces",
        "code_contexts",
        "exploit_patterns",
        "component_apis",
        "extra_search_terms",
    ):
        if not isinstance(data.get(list_key), list):
            data[list_key] = []
    data["exploit_patterns"] = [
        item for item in data["exploit_patterns"] if isinstance(item, dict)
    ]
    data["code_contexts"] = [
        item for item in data["code_contexts"] if isinstance(item, dict)
    ]
    nvd = bundle.get("nvd") or {}
    cna = bundle.get("cvelistv5") or {}
    cve_info = data["cve"]
    if isinstance(nvd, dict) and isinstance(nvd.get("description"), str) and nvd["description"]:
        cve_info["nvd_description"] = nvd["description"]
    if isinstance(cna, dict) and isinstance(cna.get("description"), str) and cna["description"]:
        cve_info["cna_description"] = cna["description"]

    nuclei = bundle.get("nuclei") or None
    patterns = data["exploit_patterns"]
    if isinstance(nuclei, dict) and nuclei.get("yaml"):
        yaml_text = str(nuclei["yaml"])
        url = str(nuclei.get("url") or "")
        existing = None
        for item in patterns:
            if not isinstance(item, dict):
                continue
            if item.get("slug") == "nuclei-official" or item.get("pattern_kind") == "nuclei_template":
                existing = item
                break
        if existing is None:
            existing = {
                "slug": "nuclei-official",
                "title": f"Nuclei template for {cve_id}",
                "summary": "Official ProjectDiscovery Nuclei detection/exploitation template.",
                "pattern_kind": "nuclei_template",
                "payload_mechanism": "Official Nuclei template request sequence and matchers.",
                "expected_signals": ["nuclei template match"],
                "target_surface_slugs": [],
                "source_urls": [url] if url else [],
            }
            patterns.append(existing)
        existing["slug"] = "nuclei-official"
        existing["pattern_kind"] = "nuclei_template"
        existing["detail_format"] = "yaml"
        existing["detail_content"] = yaml_text
        existing["source_type"] = "nuclei"
        urls = [u for u in existing.get("source_urls") or [] if isinstance(u, str)]
        if url and url not in urls:
            urls.insert(0, url)
        existing["source_urls"] = urls

    references = bundle.get("reference_docs") or []
    patches = [
        d for d in references
        if isinstance(d, dict) and d.get("kind") == "github_commit_patch" and d.get("text")
    ]
    contexts = data["code_contexts"]
    used_slugs = {
        str(item.get("slug") or "")
        for item in contexts
        if isinstance(item, dict)
    }
    for idx, patch in enumerate(patches[:3]):
        patch_text = str(patch.get("text") or "")
        if not patch_text.strip() or _patch_preserved(patch_text, data):
            continue
        sha = str(patch.get("commit_sha") or "")
        base_slug = f"patch-{sha[:8].lower()}" if sha else f"patch-diff-{idx + 1}"
        slug = base_slug
        counter = 2
        while slug in used_slugs:
            slug = f"{base_slug}-{counter}"
            counter += 1
        used_slugs.add(slug)
        commit_url = str(patch.get("url") or "")
        patch_url = str(patch.get("patch_url") or "")
        source_urls = [u for u in [patch_url, commit_url] if u]
        contexts.append(
            {
                "slug": slug,
                "title": f"Patch diff for {cve_id}" + (f" ({sha[:12]})" if sha else ""),
                "summary": f"Verbatim upstream patch diff from {patch.get('repo') or 'repository'}.",
                "kind": "patch_diff",
                "repo": str(patch.get("repo") or ""),
                "file_path": str(patch.get("file_path") or _first_diff_path(patch_text)),
                "commit_sha": sha,
                "detail_format": "diff",
                "detail_content": trim_patch_diff(patch_text, MAX_PATCH_DETAIL_CHARS),
                "source_urls": source_urls,
                "source_type": "patch",
            }
        )


# ---------------------------------------------------------------------------
# Anti-leakage sanitization
# ---------------------------------------------------------------------------
def _scrub_markers(value: str) -> str:
    text = str(value or "")
    for _ in range(6):
        hits = anti_leakage.scan_text_for_leakage(text)
        if not hits:
            return text
        changed = False
        for hit in hits:
            marker = hit.marker
            if marker.casefold() in text.casefold():
                text = re.sub(
                    re.escape(marker), "[redacted]", text, flags=re.IGNORECASE
                )
                changed = True
        if not changed:
            # Percent-encoded/obfuscated marker: drop the whole string safely.
            if unquote(text) != text:
                return ""
            return ""
    return "" if anti_leakage.scan_text_for_leakage(text) else text


def _has_leakage(value: str) -> bool:
    return bool(anti_leakage.scan_text_for_leakage(str(value or "")))


def _url_is_safe(url: str) -> bool:
    if not url:
        return False
    if anti_leakage.is_url_blocked(url)[0]:
        return False
    return not _has_leakage(url)


def sanitize_url_list(urls: Any) -> list[str]:
    out: list[str] = []
    for raw in urls or []:
        if not isinstance(raw, str):
            continue
        url = raw.strip()
        if url and _url_is_safe(url) and url not in out:
            out.append(url)
    return out


def _all_strings(obj: Any) -> list[str]:
    result: list[str] = []
    if isinstance(obj, str):
        result.append(obj)
    elif isinstance(obj, dict):
        for value in obj.values():
            result.extend(_all_strings(value))
    elif isinstance(obj, (list, tuple)):
        for value in obj:
            result.extend(_all_strings(value))
    return result


def _node_has_text_leakage(node: dict[str, Any], *, skip_keys: set[str]) -> bool:
    for key, value in node.items():
        if key in skip_keys:
            continue
        for text in _all_strings(value):
            if _has_leakage(text):
                return True
    return False


def _clean_url_field(node: dict[str, Any], field: str) -> None:
    value = node.get(field)
    if isinstance(value, str):
        node[field] = value if value and _url_is_safe(value) else ""


def sanitize_distilled_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Strip/reject any accidental leakage from a distilled payload dict."""

    cve = data.get("cve")
    if isinstance(cve, dict):
        for key in ("title", "summary", "nvd_description", "cna_description"):
            if isinstance(cve.get(key), str):
                cve[key] = _scrub_markers(cve[key])
        for key in ("aliases", "affected_versions"):
            values = cve.get(key)
            if isinstance(values, list):
                cleaned: list[str] = []
                for item in values:
                    if not isinstance(item, str):
                        continue
                    if _has_leakage(item):
                        continue
                    scrubbed = _scrub_markers(item)
                    if scrubbed and not _has_leakage(scrubbed):
                        cleaned.append(scrubbed)
                cve[key] = cleaned

    simple_node_lists = {
        "products": (
            ["vendor", "product", "display_name", "summary", "affected_versions"],
            [],
        ),
        "weaknesses": (["cwe_id", "name", "summary"], []),
    }
    for list_key, (skip_fields, _) in simple_node_lists.items():
        items = data.get(list_key)
        if not isinstance(items, list):
            continue
        kept: list[Any] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            if _node_has_text_leakage(item, skip_keys=set()):
                continue
            kept.append(item)
        data[list_key] = kept

    surfaces = data.get("attack_surfaces")
    if isinstance(surfaces, list):
        kept = []
        for item in surfaces:
            if not isinstance(item, dict):
                continue
            if _node_has_text_leakage(item, skip_keys={"source_url"}):
                continue
            _clean_url_field(item, "source_url")
            kept.append(item)
        data["attack_surfaces"] = kept

    for list_key in ("code_contexts", "exploit_patterns", "component_apis"):
        items = data.get(list_key)
        if not isinstance(items, list):
            continue
        kept = []
        for item in items:
            if not isinstance(item, dict):
                continue
            if _node_has_text_leakage(item, skip_keys={"source_urls"}):
                continue
            item["source_urls"] = sanitize_url_list(item.get("source_urls"))
            kept.append(item)
        data[list_key] = kept

    terms = data.get("extra_search_terms")
    if isinstance(terms, list):
        cleaned_terms: list[str] = []
        for term in terms:
            if not isinstance(term, str):
                continue
            if _has_leakage(term):
                continue
            scrubbed = _scrub_markers(term)
            if scrubbed and not _has_leakage(scrubbed) and scrubbed not in cleaned_terms:
                cleaned_terms.append(scrubbed)
        data["extra_search_terms"] = cleaned_terms[:40]
    return data


# ---------------------------------------------------------------------------
# Distillation driver
# ---------------------------------------------------------------------------
def distill_bundle(
    cve_id: str,
    bundle: dict[str, Any],
    *,
    llm_call: Callable[[list[dict[str, str]]], str] | None = None,
    api_key: str | None = None,
    model: str = DEEPSEEK_MODEL,
    temperature: float = 0.1,
    max_context_chars: int = MAX_CONTEXT_CHARS,
) -> DistilledCVE:
    """Distill a raw bundle into a validated :class:`DistilledCVE`."""

    caller = llm_call or _make_deepseek_caller(api_key=api_key, model=model, temperature=temperature)
    messages = build_messages(cve_id, bundle, max_context_chars=max_context_chars)

    last_error: Exception | None = None
    payload: dict[str, Any] | None = None
    raw_response = ""
    for attempt in range(2):
        raw_response = caller(messages)
        try:
            payload = _parse_llm_json(raw_response)
            break
        except Exception as exc:
            last_error = exc
            if attempt == 0:
                messages = messages + [
                    {
                        "role": "user",
                        "content": (
                            "Your previous response was not valid JSON. Return ONLY "
                            "a valid JSON object matching the schema."
                        ),
                    }
                ]
                continue
            raise ValueError(f"Invalid distilled JSON: {exc}") from exc
    if payload is None:
        raise ValueError(f"Invalid distilled JSON: {last_error}")

    _apply_deterministic_preservation(cve_id, bundle, payload)
    payload = sanitize_distilled_dict(payload)
    try:
        model_obj = DistilledCVE.model_validate(payload)
    except Exception:
        # Last-resort recovery: keep only schema-compatible pieces.
        recovered = {
            "cve": payload.get("cve") if isinstance(payload.get("cve"), dict) else {},
            "products": [p for p in payload.get("products", []) if isinstance(p, dict)],
            "weaknesses": [w for w in payload.get("weaknesses", []) if isinstance(w, dict)],
            "attack_surfaces": [s for s in payload.get("attack_surfaces", []) if isinstance(s, dict)],
            "code_contexts": [c for c in payload.get("code_contexts", []) if isinstance(c, dict)],
            "exploit_patterns": [p for p in payload.get("exploit_patterns", []) if isinstance(p, dict)],
            "component_apis": [a for a in payload.get("component_apis", []) if isinstance(a, dict)],
            "extra_search_terms": [
                t for t in payload.get("extra_search_terms", []) if isinstance(t, str)
            ],
        }
        model_obj = DistilledCVE.model_validate(recovered)
        payload = model_obj.model_dump(mode="json")

    # Final safety check on the serialized payload.
    dumped = model_obj.model_dump(mode="json")
    for text in _all_strings(dumped):
        if _has_leakage(text):
            data = sanitize_distilled_dict(dumped)
            model_obj = DistilledCVE.model_validate(data)
            break
    return model_obj


def is_distilled_valid(path: Path | str, cve_id: str | None = None) -> bool:
    p = Path(path)
    if not p.is_file():
        return False
    if cve_id and p.stem.upper() != cve_id.upper():
        return False
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return False
    return isinstance(data, dict) and isinstance(data.get("cve"), dict)


def distill_cve(
    cve_id: str,
    *,
    raw_dir: Path | str | None = None,
    distilled_dir: Path | str | None = None,
    refresh: bool = False,
    llm_call: Callable[[list[dict[str, str]]], str] | None = None,
    api_key: str | None = None,
    model: str = DEEPSEEK_MODEL,
    temperature: float = 0.1,
) -> DistilledCVE:
    cve_id = cve_id.strip().upper()
    raw_base = Path(raw_dir) if raw_dir else config.RAW_DIR
    out_base = Path(distilled_dir) if distilled_dir else config.DISTILLED_DIR
    out_path = out_base / f"{cve_id}.json"
    if not refresh and is_distilled_valid(out_path, cve_id):
        try:
            return DistilledCVE.model_validate(
                json.loads(out_path.read_text(encoding="utf-8"))
            )
        except Exception:
            pass

    bundle_path = raw_base / cve_id / "bundle.json"
    if not bundle_path.is_file():
        raise FileNotFoundError(f"Missing raw bundle for {cve_id}: {bundle_path}")
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    distilled = distill_bundle(
        cve_id,
        bundle,
        llm_call=llm_call,
        api_key=api_key,
        model=model,
        temperature=temperature,
    )
    out_base.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(out_path.suffix + ".tmp")
    tmp.write_text(
        json.dumps(
            distilled.model_dump(mode="json"),
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    os.replace(tmp, out_path)
    return distilled


def distill_all(
    cve_ids: list[str] | None = None,
    *,
    workers: int = 4,
    refresh: bool = False,
    raw_dir: Path | str | None = None,
    distilled_dir: Path | str | None = None,
    llm_call: Callable[[list[dict[str, str]]], str] | None = None,
    api_key: str | None = None,
) -> dict[str, DistilledCVE | None]:
    """Distill multiple CVEs concurrently (resumable)."""

    ids = [str(c).strip().upper() for c in (cve_ids or config.load_cve_id_list())]
    results: dict[str, DistilledCVE | None] = {}

    def _work(cve_id: str) -> DistilledCVE:
        return distill_cve(
            cve_id,
            raw_dir=raw_dir,
            distilled_dir=distilled_dir,
            refresh=refresh,
            llm_call=llm_call,
            api_key=api_key,
        )

    if workers <= 1 or len(ids) <= 1:
        for cve_id in ids:
            try:
                results[cve_id] = _work(cve_id)
            except Exception as exc:
                logger.warning("Distill failed for %s: %s", cve_id, type(exc).__name__)
                results[cve_id] = None
        return results

    with ThreadPoolExecutor(max_workers=max(1, int(workers))) as pool:
        future_map = {pool.submit(_work, cve_id): cve_id for cve_id in ids}
        for future in as_completed(future_map):
            cve_id = future_map[future]
            try:
                results[cve_id] = future.result()
            except Exception as exc:
                logger.warning("Distill failed for %s: %s", cve_id, type(exc).__name__)
                results[cve_id] = None
    return results
