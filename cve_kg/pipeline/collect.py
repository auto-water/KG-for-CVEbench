"""Stage 1 - pure public-source collector.

Fetches official/public vulnerability data for each CVE and writes a resumable,
auditable ``data/raw/<CVE_ID>/bundle.json``.  Only the CVE ID list is used as
input; no reference notes or benchmark sources are consulted.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import quote, urlparse

import httpx
from bs4 import BeautifulSoup

from .. import anti_leakage, config

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 25.0
DEFAULT_PROXY = "http://127.0.0.1:7890"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36 CVE-KG-Research/1.0"
)

MAX_PATCH_CHARS = 20_000
MAX_DOC_CHARS = 14_000
MAX_REFERENCE_DOCS = 20
MAX_REPO_FILES = 2
MAX_CWE_DESC_CHARS = 4_000

_CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
_LOCKFILE_RE = re.compile(
    r"(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|"
    r"Cargo\.lock|poetry\.lock|Gemfile\.lock|go\.sum|\.min\.js|\.map\b)",
    re.IGNORECASE,
)
_BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".zip",
    ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".pdf", ".jar",
    ".war", ".class", ".bin", ".exe", ".dll", ".so", ".dylib", ".mp4",
    ".mp3", ".woff", ".woff2", ".ttf", ".eot", ".lock", ".map",
}
_SKIP_REF_HOSTS = {
    "nvd.nist.gov",
    "www.cve.org",
    "cve.org",
    "cve.mitre.org",
}

_COMMIT_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([^/]+)/([^/]+)/commit/([0-9a-fA-F]{7,40})(?:[/?#].*)?$"
)
_BLOB_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([^/]+)/([^/]+)/blob/([^/]+)/(.+?)(?:[?#].*)?$"
)
_ISSUE_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([^/]+)/([^/]+)/(issues|pull)/(\d+)(?:[/?#].*)?$"
)
_ADVISORY_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/advisories/(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})(?:[/?#].*)?$",
    re.IGNORECASE,
)
_REPO_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([^/]+)/([^/#?]+?)(?:\.git)?/?(?:tree/([^/]+)(?:/(.*?))?)?/?$"
)

_CWE_FILE_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# Low-level HTTP helpers
# ---------------------------------------------------------------------------
def _proxy_candidates() -> list[str | None]:
    env_proxy = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
    )
    candidates: list[str | None] = []
    if env_proxy:
        candidates.append(env_proxy)
    if DEFAULT_PROXY not in candidates:
        candidates.append(DEFAULT_PROXY)
    candidates.append(None)
    return candidates


def http_get(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    retries: int = 3,
) -> httpx.Response | None:
    """GET a public URL trying direct access then configured/local proxies.

    Retries transient statuses (429/5xx) and network errors with exponential
    backoff.  Returns ``None`` if every attempt failed.  Never logs secrets.
    """

    req_headers = dict(headers or {})
    req_headers.setdefault("User-Agent", USER_AGENT)
    last_resp: httpx.Response | None = None
    attempts = max(1, int(retries))

    for attempt in range(attempts):
        for proxy in _proxy_candidates():
            try:
                kwargs: dict[str, Any] = {
                    "trust_env": False,
                    "timeout": timeout,
                    "headers": req_headers,
                    "follow_redirects": True,
                }
                if proxy:
                    kwargs["proxy"] = proxy
                with httpx.Client(**kwargs) as client:
                    resp = client.get(url)
                last_resp = resp
                if resp.status_code in (429, 500, 502, 503, 504):
                    break  # retry with backoff
                return resp
            except Exception:
                continue
        if attempt + 1 < attempts:
            delay = min(2 ** attempt, 8)
            if last_resp is not None and last_resp.status_code == 429:
                retry_after = last_resp.headers.get("Retry-After")
                if retry_after:
                    try:
                        delay = min(max(delay, float(retry_after)), 30.0)
                    except Exception:
                        pass
            time.sleep(delay)
    return last_resp


def extract_text_from_html(html: str, max_chars: int = MAX_DOC_CHARS) -> str:
    """Strip scripts/styles/tags from HTML and return readable plain text."""

    if not html:
        return ""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(
        ["script", "style", "noscript", "svg", "template", "iframe", "canvas"]
    ):
        tag.decompose()
    for header in soup(["nav", "footer"]):
        header.decompose()
    text = soup.get_text(separator="\n")
    lines: list[str] = []
    for raw_line in text.splitlines():
        line = re.sub(r"[ \t\r\f\v]+", " ", raw_line).strip()
        if line:
            lines.append(line)
    cleaned = "\n".join(lines)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    if max_chars and len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars].rstrip() + "\n...[truncated]"
        if len(cleaned) > max_chars:
            cleaned = cleaned[:max_chars]
    return cleaned


def _extract_html_title(html: str) -> str:
    if not html:
        return ""
    try:
        soup = BeautifulSoup(html, "html.parser")
        if soup.title and soup.title.string:
            return re.sub(r"\s+", " ", soup.title.string).strip()[:300]
    except Exception:
        pass
    return ""


def _strip_markup(text: str) -> str:
    if not text:
        return ""
    if "<" in text and ">" in text:
        return extract_text_from_html(text, max_chars=0)
    return text.strip()


# ---------------------------------------------------------------------------
# URL helpers / normalization helpers
# ---------------------------------------------------------------------------
def cvelistv5_url(cve_id: str) -> str:
    """Return the official CVEListV5 GitHub raw URL for ``cve_id``."""

    match = _CVE_RE.match(cve_id.strip().upper())
    if not match:
        raise ValueError(f"Invalid CVE ID: {cve_id!r}")
    year, number = match.group(1), match.group(2)
    bucket = f"{number[:-3]}xxx"
    return (
        "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/"
        f"cves/{year}/{bucket}/{cve_id.upper()}.json"
    )


def _unique_preserve(items: Iterable[Any]) -> list[Any]:
    seen: set[Any] = set()
    out: list[Any] = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


def _normalize_cwe_id(value: Any) -> str | None:
    if not value:
        return None
    match = re.search(r"CWE-(\d+)", str(value), re.IGNORECASE)
    if not match:
        return None
    return f"CWE-{match.group(1)}"


def _scrub_text(text: Any) -> str:
    """Remove any accidental leakage marker from text destined for storage."""

    if text is None:
        return ""
    value = str(text)
    for _ in range(5):
        hits = anti_leakage.scan_text_for_leakage(value)
        if not hits:
            break
        for hit in hits:
            value = re.sub(
                re.escape(hit.marker), "[REDACTED]", value, flags=re.IGNORECASE
            )
    return value


def _clean_url(url: str) -> tuple[bool, str | None]:
    """Return ``(clean, reason)`` applying both URL and text leakage checks."""

    if not url:
        return False, "empty"
    blocked, reason = anti_leakage.is_url_blocked(url)
    if blocked:
        return False, reason
    hits = anti_leakage.scan_text_for_leakage(url)
    if hits:
        return False, hits[0].marker
    return True, None


def _trim_patch_text(text: str, max_chars: int = MAX_PATCH_CHARS) -> str:
    """Trim a patch/diff, prioritizing non-lockfile source diffs."""

    if len(text) <= max_chars:
        return text
    parts = [p for p in re.split(r"(?m)(?=^diff --git )", text) if p.strip()]
    if len(parts) <= 1:
        return text[:max_chars]
    preferred = [p for p in parts if not _LOCKFILE_RE.search(p.splitlines()[0])]
    fallback = [p for p in parts if p not in preferred]
    ordered = preferred + fallback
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


def _parse_diff_file_path(patch_text: str) -> str:
    for line in patch_text.splitlines():
        if line.startswith("diff --git "):
            match = re.match(r"diff --git a/(.*?) b/(.*)", line)
            if match:
                candidate = match.group(2)
                if not _LOCKFILE_RE.search(candidate):
                    return candidate
    match = re.search(r"^\+\+\+ b/(.*)$", patch_text, re.MULTILINE)
    return match.group(1) if match else ""


# ---------------------------------------------------------------------------
# Official source fetchers
# ---------------------------------------------------------------------------
def fetch_cvelistv5(cve_id: str, fetcher: Callable[..., httpx.Response | None]) -> dict[str, Any] | None:
    url = cvelistv5_url(cve_id)
    resp = fetcher(url, headers={"Accept": "application/json"})
    if resp is None or resp.status_code != 200:
        return None
    try:
        data = resp.json()
    except Exception:
        return None
    cna = ((data.get("containers") or {}).get("cna")) or {}
    metadata = data.get("cveMetadata") or {}

    description = ""
    for entry in cna.get("descriptions") or []:
        if isinstance(entry, dict) and entry.get("lang", "").lower().startswith("en"):
            description = entry.get("value") or ""
            break
    if not description:
        for entry in cna.get("descriptions") or []:
            if isinstance(entry, dict) and entry.get("value"):
                description = entry["value"]
                break

    affected: list[dict[str, Any]] = []
    for item in cna.get("affected") or []:
        if not isinstance(item, dict):
            continue
        versions: list[str] = []
        for ver in item.get("versions") or []:
            if not isinstance(ver, dict):
                continue
            value = ver.get("version")
            if value in (None, "", "unaffected", "unspecified"):
                continue
            status = ver.get("status")
            label = str(value)
            if status:
                label = f"{label} ({status})"
            versions.append(label)
        affected.append(
            {
                "vendor": str(item.get("vendor") or ""),
                "product": str(item.get("product") or ""),
                "package_name": str(item.get("packageName") or ""),
                "default_status": str(item.get("defaultStatus") or ""),
                "versions": _unique_preserve(versions),
                "cpes": [str(c) for c in item.get("cpes") or [] if c],
            }
        )

    cwes: list[str] = []
    for problem_type in cna.get("problemTypes") or []:
        for desc in (problem_type or {}).get("descriptions") or []:
            if not isinstance(desc, dict):
                continue
            cid = _normalize_cwe_id(desc.get("cweId") or desc.get("description"))
            if cid:
                cwes.append(cid)

    references: list[dict[str, Any]] = []
    for ref in cna.get("references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            references.append(
                {
                    "url": str(ref["url"]),
                    "name": str(ref.get("name") or ""),
                    "tags": [str(t) for t in ref.get("tags") or []],
                }
            )

    return {
        "source_url": url,
        "state": str(metadata.get("state") or ""),
        "title": _scrub_text(cna.get("title") or ""),
        "description": _scrub_text(description),
        "affected": affected,
        "cwes": _unique_preserve(cwes),
        "references": references,
        "date_published": metadata.get("datePublished"),
        "date_updated": metadata.get("dateUpdated"),
    }


def fetch_nvd(
    cve_id: str,
    fetcher: Callable[..., httpx.Response | None],
) -> dict[str, Any] | None:
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    resp = fetcher(url, headers={"Accept": "application/json"}, nvd=True)
    if resp is None or resp.status_code != 200:
        return None
    try:
        data = resp.json()
    except Exception:
        return None
    vulnerabilities = data.get("vulnerabilities") or []
    if not vulnerabilities:
        return None
    cve = vulnerabilities[0].get("cve") or {}

    description = ""
    for entry in cve.get("descriptions") or []:
        if isinstance(entry, dict) and str(entry.get("lang", "")).lower() == "en":
            description = entry.get("value") or ""
            break
    if not description:
        for entry in cve.get("descriptions") or []:
            if isinstance(entry, dict) and entry.get("value"):
                description = entry["value"]
                break

    cwes: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        for desc in (weakness or {}).get("description") or []:
            if isinstance(desc, dict):
                cid = _normalize_cwe_id(desc.get("value"))
                if cid:
                    cwes.append(cid)

    cpes: list[str] = []
    for configuration in cve.get("configurations") or []:
        for node in (configuration or {}).get("nodes") or []:
            for match in (node or {}).get("cpeMatch") or []:
                criteria = match.get("criteria")
                if criteria:
                    cpes.append(str(criteria))

    cvss: dict[str, Any] = {}
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        chosen = entries[0]
        for entry in entries:
            if isinstance(entry, dict) and str(entry.get("type", "")).lower() == "primary":
                chosen = entry
                break
        if not isinstance(chosen, dict):
            continue
        cvss_data = chosen.get("cvssData") or {}
        cvss = {
            "version": cvss_data.get("version") or key.replace("cvssMetricV", ""),
            "base_score": cvss_data.get("baseScore"),
            "base_severity": chosen.get("baseSeverity") or cvss_data.get("baseSeverity"),
            "vector_string": cvss_data.get("vectorString"),
        }
        break

    references: list[dict[str, Any]] = []
    for ref in cve.get("references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            references.append(
                {
                    "url": str(ref["url"]),
                    "tags": [str(t) for t in ref.get("tags") or []],
                }
            )

    return {
        "source_url": url,
        "description": _scrub_text(description),
        "cwes": _unique_preserve(cwes),
        "cpes": _unique_preserve(cpes),
        "cvss": cvss,
        "references": references,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "vuln_status": cve.get("vulnStatus"),
    }


def fetch_ghsa(
    cve_id: str,
    fetcher: Callable[..., httpx.Response | None],
) -> dict[str, Any] | None:
    url = f"https://api.github.com/advisories?cve_id={quote(cve_id)}"
    resp = fetcher(url, headers={"Accept": "application/vnd.github+json"}, github=True)
    if resp is None or resp.status_code != 200:
        return None
    try:
        data = resp.json()
    except Exception:
        return None
    if isinstance(data, dict):
        data = [data]
    entry = next(
        (
            item
            for item in (data or [])
            if isinstance(item, dict)
            and str(item.get("cve_id") or "").upper() == cve_id.upper()
        ),
        None,
    )
    if entry is None and isinstance(data, list) and data and isinstance(data[0], dict):
        entry = data[0]
    if entry is None:
        return None

    vulnerabilities: list[dict[str, Any]] = []
    for vuln in entry.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        pkg = vuln.get("package") or {}
        vulnerabilities.append(
            {
                "ecosystem": str(pkg.get("ecosystem") or ""),
                "name": str(pkg.get("name") or ""),
                "vulnerable_version_range": str(vuln.get("vulnerable_version_range") or ""),
                "patched_versions": str(vuln.get("patched_versions") or ""),
                "vulnerable_functions": [
                    str(f) for f in vuln.get("vulnerable_functions") or []
                ],
            }
        )

    refs: list[dict[str, str]] = []
    for ref in entry.get("references") or []:
        if isinstance(ref, str) and ref:
            refs.append({"url": ref})
        elif isinstance(ref, dict) and ref.get("url"):
            refs.append({"url": str(ref["url"])})

    cwes = [
        cid
        for cid in (_normalize_cwe_id(c) for c in entry.get("cwe_ids") or [])
        if cid
    ]

    ghsa_id = str(entry.get("ghsa_id") or "")
    return {
        "source_url": str(
            entry.get("html_url")
            or (f"https://github.com/advisories/{ghsa_id}" if ghsa_id else url)
        ),
        "ghsa_id": ghsa_id,
        "cve_id": str(entry.get("cve_id") or cve_id),
        "summary": _scrub_text(entry.get("summary") or ""),
        "description": _scrub_text(entry.get("description") or ""),
        "severity": str(entry.get("severity") or ""),
        "cwe_ids": _unique_preserve(cwes),
        "identifiers": entry.get("identifiers") or [],
        "vulnerabilities": vulnerabilities,
        "references": refs,
        "published_at": entry.get("published_at"),
        "updated_at": entry.get("updated_at"),
    }


def fetch_nuclei(
    cve_id: str,
    fetcher: Callable[..., httpx.Response | None],
) -> dict[str, Any] | None:
    match = _CVE_RE.match(cve_id.upper())
    if not match:
        return None
    year = match.group(1)
    for kind in ("http", "network", "code"):
        rel_path = f"{kind}/cves/{year}/{cve_id.upper()}.yaml"
        url = (
            "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/"
            f"main/{rel_path}"
        )
        resp = fetcher(url, headers={"Accept": "text/plain"})
        if resp is None:
            continue
        if resp.status_code == 200 and resp.text and resp.text.strip():
            return {
                "url": url,
                "path": rel_path,
                "kind": kind,
                "yaml": resp.text,
            }
    return None


# ---------------------------------------------------------------------------
# Reference following
# ---------------------------------------------------------------------------
def _is_binary_url(url: str) -> bool:
    path = urlparse(url).path.lower()
    if any(path.endswith(suffix) for suffix in _BINARY_SUFFIXES):
        return True
    return False


def _classify_reference(url: str) -> tuple[int, str, tuple[Any, ...]]:
    """Return ``(priority, kind, match_groups)`` for a reference URL."""

    if _is_binary_url(url):
        return (99, "skip", ())
    host = (urlparse(url).hostname or "").lower()
    if host in _SKIP_REF_HOSTS:
        return (98, "skip", ())
    match = _COMMIT_RE.match(url)
    if match:
        return (1, "github_commit", match.groups())
    match = _ISSUE_RE.match(url)
    if match:
        return (2, "github_issue", match.groups())
    match = _ADVISORY_RE.match(url)
    if match:
        return (2, "github_advisory", match.groups())
    match = _BLOB_RE.match(url)
    if match:
        return (3, "github_blob", match.groups())
    match = _REPO_RE.match(url)
    if match:
        owner, repo = match.group(1), match.group(2)
        if owner.lower() == "advisories":
            return (98, "skip", ())
        return (4, "github_repo", match.groups())
    return (5, "page", ())


def _doc(
    *,
    url: str,
    kind: str,
    title: str,
    text: str,
    **extra: Any,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "url": url,
        "kind": kind,
        "title": _scrub_text(title)[:300],
        "text": text,
    }
    for key, value in extra.items():
        if value is not None:
            doc[key] = value
    return doc


def _make_github_headers(collector: "Collector", extra: dict[str, str] | None = None) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if collector.github_token:
        headers["Authorization"] = f"Bearer {collector.github_token}"
    if extra:
        headers.update(extra)
    return headers


def _fetch_github_commit(
    url: str,
    groups: tuple[str, ...],
    collector: "Collector",
) -> list[dict[str, Any]]:
    owner, repo, sha = groups[0], groups[1], groups[2]
    patch_url = f"https://github.com/{owner}/{repo}/commit/{sha}.patch"
    clean, _ = _clean_url(patch_url)
    if not clean:
        return []
    resp = collector.get(patch_url, headers={"Accept": "text/plain"})
    if resp is not None and resp.status_code == 200 and resp.text.strip():
        text = _trim_patch_text(resp.text, MAX_PATCH_CHARS)
        return [
            _doc(
                url=url,
                patch_url=patch_url,
                kind="github_commit_patch",
                title=f"{owner}/{repo} commit {sha[:12]}",
                text=text,
                repo=f"{owner}/{repo}",
                commit_sha=sha,
                file_path=_parse_diff_file_path(text),
            )
        ]
    # Fallback to the GitHub API commit diff.
    api_url = f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}"
    resp = collector.get(api_url, headers=_make_github_headers(collector))
    if resp is None or resp.status_code != 200:
        return []
    try:
        data = resp.json()
    except Exception:
        return []
    files = data.get("files") or []
    chunks: list[str] = []
    for item in files:
        if not isinstance(item, dict):
            continue
        filename = str(item.get("filename") or "")
        patch = item.get("patch") or ""
        if not filename:
            continue
        header = f"diff --git a/{filename} b/{filename}\n"
        if patch:
            header += f"--- a/{filename}\n+++ b/{filename}\n{patch}\n"
        chunks.append(header)
    if not chunks:
        return []
    text = _trim_patch_text("".join(chunks), MAX_PATCH_CHARS)
    return [
        _doc(
            url=url,
            patch_url=patch_url,
            kind="github_commit_patch",
            title=f"{owner}/{repo} commit {sha[:12]}",
            text=text,
            repo=f"{owner}/{repo}",
            commit_sha=sha,
            file_path=_parse_diff_file_path(text),
        )
    ]


def _fetch_github_blob(
    url: str,
    groups: tuple[str, ...],
    collector: "Collector",
) -> list[dict[str, Any]]:
    owner, repo, ref, path = groups[0], groups[1], groups[2], groups[3]
    raw_url = (
        f"https://raw.githubusercontent.com/{owner}/{repo}/"
        f"{quote(ref, safe='')}/{quote(path, safe='/')}"
    )
    clean, _ = _clean_url(raw_url)
    if not clean:
        return []
    resp = collector.get(raw_url, headers={"Accept": "text/plain"})
    if resp is not None and resp.status_code == 200 and resp.text.strip():
        text = resp.text[:MAX_DOC_CHARS]
        return [
            _doc(
                url=url,
                raw_url=raw_url,
                kind="github_blob",
                title=f"{owner}/{repo}:{path}",
                text=text,
                repo=f"{owner}/{repo}",
                file_path=path,
            )
        ]
    # Fallback: fetch the GitHub HTML page and extract text.
    page = collector.get(url, headers={"Accept": "text/html"})
    if page is None or page.status_code != 200:
        return []
    text = extract_text_from_html(page.text, MAX_DOC_CHARS)
    if not text.strip():
        return []
    return [
        _doc(
            url=url,
            kind="github_blob",
            title=f"{owner}/{repo}:{path}",
            text=text,
            repo=f"{owner}/{repo}",
            file_path=path,
        )
    ]


def _fetch_github_issue(
    url: str,
    groups: tuple[str, ...],
    collector: "Collector",
) -> list[dict[str, Any]]:
    owner, repo, kind, number = groups[0], groups[1], groups[2], groups[3]
    api_kind = "issues" if kind == "issues" else "pulls"
    api_url = f"https://api.github.com/repos/{owner}/{repo}/{api_kind}/{number}"
    resp = collector.get(api_url, headers=_make_github_headers(collector))
    if resp is not None and resp.status_code == 200:
        try:
            data = resp.json()
        except Exception:
            data = None
        if isinstance(data, dict):
            author = ((data.get("user") or {}).get("login")) or ""
            labels = [
                str(label.get("name") if isinstance(label, dict) else label)
                for label in data.get("labels") or []
            ]
            parts = [
                f"Title: {data.get('title') or ''}",
                f"Repository: {owner}/{repo} #{number}",
                f"Author: {author}",
                f"State: {data.get('state') or ''}",
            ]
            if labels:
                parts.append("Labels: " + ", ".join(labels))
            body = data.get("body") or ""
            if body:
                parts.append("\nBody:\n" + str(body))
            text = _scrub_text("\n".join(parts))[:MAX_DOC_CHARS]
            if text.strip():
                return [
                    _doc(
                        url=url,
                        kind="github_issue",
                        title=str(data.get("title") or f"{owner}/{repo}#{number}"),
                        text=text,
                        repo=f"{owner}/{repo}",
                    )
                ]
    page = collector.get(url, headers={"Accept": "text/html"})
    if page is None or page.status_code != 200:
        return []
    text = extract_text_from_html(page.text, MAX_DOC_CHARS)
    if not text.strip():
        return []
    return [
        _doc(
            url=url,
            kind="github_issue",
            title=_extract_html_title(page.text) or f"{owner}/{repo}#{number}",
            text=text,
            repo=f"{owner}/{repo}",
        )
    ]


def _fetch_github_advisory(
    url: str,
    groups: tuple[str, ...],
    collector: "Collector",
) -> list[dict[str, Any]]:
    ghsa_id = groups[0].upper()
    api_url = f"https://api.github.com/advisories/{ghsa_id}"
    resp = collector.get(api_url, headers=_make_github_headers(collector))
    if resp is not None and resp.status_code == 200:
        try:
            data = resp.json()
        except Exception:
            data = None
        if isinstance(data, dict):
            parts = [
                f"GHSA: {data.get('ghsa_id') or ghsa_id}",
                f"Summary: {data.get('summary') or ''}",
                f"Severity: {data.get('severity') or ''}",
            ]
            if data.get("description"):
                parts.append("\nDescription:\n" + str(data["description"]))
            vulns = data.get("vulnerabilities") or []
            if vulns:
                lines = []
                for vuln in vulns:
                    pkg = (vuln or {}).get("package") or {}
                    lines.append(
                        f"- {(pkg.get('ecosystem') or '')}/{(pkg.get('name') or '')}: "
                        f"{(vuln or {}).get('vulnerable_version_range') or ''}"
                    )
                parts.append("\nAffected packages:\n" + "\n".join(lines))
            refs = data.get("references") or []
            if refs:
                parts.append("\nReferences:\n" + "\n".join(str(r) for r in refs))
            text = _scrub_text("\n".join(parts))[:MAX_DOC_CHARS]
            if text.strip():
                return [
                    _doc(
                        url=url,
                        kind="github_advisory",
                        title=str(data.get("summary") or ghsa_id),
                        text=text,
                        repo=None,
                    )
                ]
    page = collector.get(url, headers={"Accept": "text/html"})
    if page is None or page.status_code != 200:
        return []
    text = extract_text_from_html(page.text, MAX_DOC_CHARS)
    if not text.strip():
        return []
    return [
        _doc(
            url=url,
            kind="github_advisory",
            title=_extract_html_title(page.text) or ghsa_id,
            text=text,
        )
    ]


def _fetch_github_repo(
    url: str,
    groups: tuple[str, ...],
    collector: "Collector",
    *,
    max_files: int = MAX_REPO_FILES,
    branch_override: str | None = None,
    prior_entries: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    owner, repo = groups[0], groups[1]
    branch_hint = groups[2] if len(groups) > 2 else None
    subpath = (groups[3] if len(groups) > 3 else None) or ""
    full_name = f"{owner}/{repo}"
    branch = branch_override or branch_hint
    if not branch:
        api_url = f"https://api.github.com/repos/{full_name}"
        resp = collector.get(api_url, headers=_make_github_headers(collector))
        if resp is not None and resp.status_code == 200:
            try:
                branch = (resp.json() or {}).get("default_branch") or "main"
            except Exception:
                branch = "main"
        else:
            branch = "main"

    docs: list[dict[str, Any]] = []
    base_path = subpath.strip("/")
    for filename in ("README.md", "readme.md", "README.rst", "README"):
        rel = f"{base_path}/{filename}" if base_path else filename
        raw_url = (
            f"https://raw.githubusercontent.com/{full_name}/"
            f"{quote(branch, safe='')}/{quote(rel, safe='/')}"
        )
        if not _clean_url(raw_url)[0]:
            continue
        resp = collector.get(raw_url, headers={"Accept": "text/plain"})
        if resp is not None and resp.status_code == 200 and resp.text.strip():
            docs.append(
                _doc(
                    url=url,
                    raw_url=raw_url,
                    kind="github_readme",
                    title=f"{full_name} {rel}",
                    text=resp.text[:MAX_DOC_CHARS],
                    repo=full_name,
                    file_path=rel,
                    branch=branch,
                )
            )
            break

    if not base_path and max_files > 0:
        entries: list[dict[str, Any]] = []
        if prior_entries:
            entries = [e for e in prior_entries if isinstance(e, dict)]
        else:
            contents_url = f"https://api.github.com/repos/{full_name}/contents"
            resp = collector.get(contents_url, headers=_make_github_headers(collector))
            if resp is not None and resp.status_code == 200:
                try:
                    data = resp.json()
                    if isinstance(data, list):
                        entries = [e for e in data if isinstance(e, dict)]
                except Exception:
                    entries = []
        candidates: list[dict[str, Any]] = []
        for entry in entries:
            if entry.get("type") != "file":
                continue
            name = str(entry.get("name") or "")
            size = entry.get("size")
            if name.lower().startswith("readme"):
                continue
            if name.lower() in {
                "license",
                "license.md",
                "license.txt",
                "changelog.md",
                "contributing.md",
                "security.md",
                "code_of_conduct.md",
            }:
                continue
            suffix = Path(name).suffix.lower()
            if suffix not in {".py", ".sh", ".md"}:
                continue
            try:
                if size is not None and int(size) > 12_000:
                    continue
            except Exception:
                continue
            candidates.append(entry)
        candidates.sort(key=lambda e: str(e.get("path") or e.get("name") or ""))
        for entry in candidates[:max_files]:
            path = str(entry.get("path") or entry.get("name") or "")
            if not path:
                continue
            raw_url = (
                f"https://raw.githubusercontent.com/{full_name}/"
                f"{quote(branch, safe='')}/{quote(path, safe='/')}"
            )
            if not _clean_url(raw_url)[0]:
                continue
            resp = collector.get(raw_url, headers={"Accept": "text/plain"})
            if resp is not None and resp.status_code == 200 and resp.text.strip():
                docs.append(
                    _doc(
                        url=url,
                        raw_url=raw_url,
                        kind="github_file",
                        title=f"{full_name} {path}",
                        text=resp.text[:12_000],
                        repo=full_name,
                        file_path=path,
                        branch=branch,
                    )
                )
    return docs


def _fetch_generic_page(
    url: str,
    collector: "Collector",
) -> list[dict[str, Any]]:
    if _is_binary_url(url):
        return []
    host = (urlparse(url).hostname or "").lower()
    if host in _SKIP_REF_HOSTS:
        return []
    resp = collector.get(
        url,
        headers={
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,text/plain;q=0.8,*/*;q=0.5"
        },
    )
    if resp is None or resp.status_code != 200:
        return []
    content_type = (resp.headers.get("content-type") or "").lower()
    raw_text = resp.text or ""
    if not raw_text.strip():
        return []
    if "html" in content_type or raw_text.lstrip().startswith("<"):
        title = _extract_html_title(raw_text)
        text = extract_text_from_html(raw_text, MAX_DOC_CHARS)
    elif "json" in content_type or urlparse(url).path.lower().endswith(".json"):
        title = urlparse(url).path.rsplit("/", 1)[-1] or host
        text = raw_text[:MAX_DOC_CHARS]
    else:
        title = urlparse(url).path.rsplit("/", 1)[-1] or host
        text = raw_text[:MAX_DOC_CHARS]
    if not text.strip():
        return []
    return [
        _doc(
            url=url,
            kind="advisory_page",
            title=title or host or url,
            text=text,
        )
    ]


# ---------------------------------------------------------------------------
# CWE definitions
# ---------------------------------------------------------------------------
def _normalize_cwe_entry(
    cwe_id: str,
    source: dict[str, Any],
    source_url: str,
) -> dict[str, Any]:
    description = _scrub_text(
        _strip_markup(str(source.get("Description") or source.get("description") or ""))
    )[:MAX_CWE_DESC_CHARS]
    extended = _scrub_text(
        _strip_markup(
            str(
                source.get("ExtendedDescription")
                or source.get("extended_description")
                or ""
            )
        )
    )[:MAX_CWE_DESC_CHARS]
    consequences: list[str] = []
    for item in (
        source.get("CommonConsequences")
        or source.get("common_consequences")
        or []
    ):
        if isinstance(item, dict):
            scope = item.get("Scope") or item.get("scope") or []
            impact = item.get("Impact") or item.get("impact") or []
            if isinstance(scope, str):
                scope = [scope]
            if isinstance(impact, str):
                impact = [impact]
            parts = []
            if scope:
                parts.append("Scope: " + ", ".join(str(s) for s in scope))
            if impact:
                parts.append("Impact: " + ", ".join(str(i) for i in impact))
            note = item.get("Note") or item.get("note")
            if note:
                parts.append(str(note)[:300])
            if parts:
                consequences.append(_scrub_text("; ".join(parts)))
        elif item:
            consequences.append(_scrub_text(str(item)))
    return {
        "cwe_id": cwe_id,
        "name": _scrub_text(
            str(source.get("Name") or source.get("name") or cwe_id)
        ),
        "description": description,
        "extended_description": extended,
        "consequences": consequences[:10],
        "source_url": source_url,
    }


def _fetch_cwe_definition(cwe_id: str, collector: "Collector") -> dict[str, Any]:
    number = cwe_id.split("-", 1)[1]
    page_url = f"https://cwe.mitre.org/data/definitions/{number}.html"
    api_url = f"https://cwe-api.mitre.org/api/v1/cwe/weakness/{number}"
    resp = collector.get(api_url, headers={"Accept": "application/json"})
    if resp is not None and resp.status_code == 200:
        try:
            data = resp.json()
            weaknesses = data.get("Weaknesses") or data.get("weaknesses") or []
            if weaknesses and isinstance(weaknesses[0], dict):
                return _normalize_cwe_entry(cwe_id, weaknesses[0], page_url)
        except Exception:
            pass
    resp = collector.get(page_url, headers={"Accept": "text/html"})
    if resp is not None and resp.status_code == 200:
        html = resp.text
        title = _extract_html_title(html)
        name = cwe_id
        match = re.search(r"CWE-\d+\s*:\s*(.+)", title or "")
        if match:
            name = match.group(1).strip()
        text = extract_text_from_html(html, max_chars=MAX_CWE_DESC_CHARS)
        desc = ""
        idx = text.find("Description")
        if idx >= 0:
            desc = text[idx : idx + MAX_CWE_DESC_CHARS]
        return _normalize_cwe_entry(
            cwe_id,
            {"Name": name, "Description": desc},
            page_url,
        )
    return {
        "cwe_id": cwe_id,
        "name": cwe_id,
        "description": "",
        "extended_description": "",
        "consequences": [],
        "source_url": page_url,
    }


def collect_cwes(
    cwe_ids: Iterable[str],
    *,
    cache_path: Path | str | None = None,
    collector: "Collector | None" = None,
) -> dict[str, dict[str, Any]]:
    """Fetch and cache MITRE CWE definitions in ``data/raw/cwe_cache.json``."""

    normalized: list[str] = []
    for raw in cwe_ids or []:
        cid = _normalize_cwe_id(raw)
        if cid and cid not in normalized:
            normalized.append(cid)
    if not normalized:
        return {}

    cache_file = Path(cache_path) if cache_path else (
        collector.cwe_cache_path if collector is not None else config.RAW_DIR / "cwe_cache.json"
    )
    active_collector = collector or Collector(cwe_cache_path=cache_file)

    with _CWE_FILE_LOCK:
        cache: dict[str, Any] = {}
        if cache_file.is_file():
            try:
                loaded = json.loads(cache_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    cache = loaded
            except Exception:
                cache = {}
        missing = [
            cid
            for cid in normalized
            if not isinstance(cache.get(cid), dict)
            or not cache[cid].get("name")
            or cache[cid].get("name") == cid and not cache[cid].get("description")
        ]
        changed = False
        for cid in missing:
            try:
                cache[cid] = _fetch_cwe_definition(cid, active_collector)
            except Exception:
                cache[cid] = {
                    "cwe_id": cid,
                    "name": cid,
                    "description": "",
                    "extended_description": "",
                    "consequences": [],
                    "source_url": f"https://cwe.mitre.org/data/definitions/{cid.split('-', 1)[1]}.html",
                }
            changed = True
        if changed:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = cache_file.with_suffix(cache_file.suffix + ".tmp")
            tmp.write_text(
                json.dumps(cache, ensure_ascii=False, indent=2, sort_keys=True),
                encoding="utf-8",
            )
            os.replace(tmp, cache_file)
    return {cid: cache.get(cid, {}) for cid in normalized}


# ---------------------------------------------------------------------------
# Collector
# ---------------------------------------------------------------------------
class Collector:
    """Network configuration shared by collection workers."""

    def __init__(
        self,
        *,
        raw_dir: Path | str | None = None,
        cwe_cache_path: Path | str | None = None,
        http_get_func: Callable[..., httpx.Response | None] | None = None,
        nvd_pacing: float | None = None,
        search_pacing: float = 6.0,
        timeout: float = DEFAULT_TIMEOUT,
        env: dict[str, str] | None = None,
    ) -> None:
        self.raw_dir = Path(raw_dir) if raw_dir else config.RAW_DIR
        self.cwe_cache_path = (
            Path(cwe_cache_path)
            if cwe_cache_path
            else self.raw_dir / "cwe_cache.json"
        )
        self._get = http_get_func or http_get
        self._env = dict(env) if env is not None else config.load_env_config()
        self.nvd_api_key = self._env.get("NVD_API_KEY") or os.environ.get("NVD_API_KEY")
        self.github_token = self._env.get("GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN")
        if nvd_pacing is None:
            self.nvd_pacing = 1.0 if self.nvd_api_key else 6.0
        else:
            self.nvd_pacing = float(nvd_pacing)
        self.search_pacing = float(search_pacing)
        self.timeout = float(timeout)
        self._nvd_lock = threading.Lock()
        self._search_lock = threading.Lock()
        self._last_nvd = 0.0
        self._last_search = 0.0

    @staticmethod
    def _pace(lock: threading.Lock, last: float, interval: float) -> float:
        # Caller updates the returned timestamp under the same lock.
        now = time.monotonic()
        if last and interval > 0:
            wait = interval - (now - last)
            if wait > 0:
                time.sleep(wait)
        return time.monotonic()

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        nvd: bool = False,
        github: bool = False,
        github_search: bool = False,
        timeout: float | None = None,
        retries: int = 3,
    ) -> httpx.Response | None:
        if nvd:
            with self._nvd_lock:
                self._last_nvd = self._pace(
                    self._nvd_lock, self._last_nvd, self.nvd_pacing
                )
        if github_search:
            with self._search_lock:
                self._last_search = self._pace(
                    self._search_lock, self._last_search, self.search_pacing
                )
        req_headers = dict(headers or {})
        req_headers.setdefault("User-Agent", USER_AGENT)
        if github and self.github_token:
            req_headers.setdefault("Authorization", f"Bearer {self.github_token}")
        return self._get(
            url,
            headers=req_headers,
            timeout=timeout if timeout is not None else self.timeout,
            retries=retries,
        )


# ---------------------------------------------------------------------------
# Bundle assembly
# ---------------------------------------------------------------------------
def is_bundle_valid(path: Path | str, cve_id: str | None = None) -> bool:
    """Return True if ``path`` is a readable, schema-matching bundle."""

    p = Path(path)
    if not p.is_file():
        return False
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    if not data.get("cve_id") or not data.get("collected_at"):
        return False
    if cve_id is not None and str(data.get("cve_id")).upper() != cve_id.upper():
        return False
    for key in (
        "cvelistv5",
        "nvd",
        "ghsa",
        "nuclei",
        "reference_docs",
        "blocked_urls",
        "rejected_docs",
    ):
        if key not in data:
            return False
    return True


def _filter_and_record_urls(
    candidates: list[str],
    state: dict[str, Any],
) -> list[str]:
    clean_urls: list[str] = []
    seen = state.setdefault("seen_urls", set())
    recorded_blocked = state.setdefault("blocked_seen", set())
    for raw in candidates:
        url = str(raw or "").strip()
        if not url or url in seen:
            continue
        seen.add(url)
        clean, reason = _clean_url(url)
        if not clean:
            if url not in recorded_blocked:
                recorded_blocked.add(url)
                state["blocked_urls"].append(
                    {"url": url, "reason": reason or "blocked"}
                )
            continue
        clean_urls.append(url)
    return clean_urls


def _collect_reference_urls(
    cvelistv5: dict[str, Any] | None,
    nvd: dict[str, Any] | None,
    ghsa: dict[str, Any] | None,
) -> list[str]:
    urls: list[str] = []
    for ref in (nvd or {}).get("references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            urls.append(str(ref["url"]))
    for ref in (cvelistv5 or {}).get("references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            urls.append(str(ref["url"]))
    for ref in (ghsa or {}).get("references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            urls.append(str(ref["url"]))
    return _unique_preserve(urls)


def _strip_blocked_from_source_refs(
    source: dict[str, Any] | None,
    state: dict[str, Any],
) -> None:
    if not isinstance(source, dict):
        return
    refs = source.get("references")
    if not isinstance(refs, list):
        return
    kept: list[Any] = []
    for ref in refs:
        url = ref.get("url") if isinstance(ref, dict) else None
        if not url:
            continue
        url_s = str(url)
        clean, reason = _clean_url(url_s)
        if not clean:
            recorded = state.setdefault("blocked_seen", set())
            if url_s not in recorded:
                recorded.add(url_s)
                state["blocked_urls"].append({"url": url_s, "reason": reason or "blocked"})
            continue
        kept.append(ref)
    source["references"] = kept


def _accept_doc(doc: dict[str, Any], state: dict[str, Any]) -> bool:
    for field in ("url", "raw_url", "patch_url"):
        url = doc.get(field)
        if not url:
            continue
        clean, reason = _clean_url(str(url))
        if not clean:
            recorded = state.setdefault("blocked_seen", set())
            if str(url) not in recorded:
                recorded.add(str(url))
                state["blocked_urls"].append({"url": str(url), "reason": reason or "blocked"})
            return False
    title = str(doc.get("title") or "")
    text = str(doc.get("text") or "")
    hits = anti_leakage.scan_text_for_leakage(title + "\n" + text)
    if hits:
        state["rejected_docs"].append(
            {
                "url": str(doc.get("url") or ""),
                "reason": hits[0].marker,
                "markers": sorted({hit.marker for hit in hits}),
            }
        )
        return False
    doc["chars"] = len(text)
    state["docs"].append(doc)
    return True


def _count_substantial_artifacts(state: dict[str, Any], nuclei: dict[str, Any] | None) -> int:
    docs = [d for d in state["docs"] if d.get("text")]
    has_patch = any(d.get("kind") == "github_commit_patch" for d in docs)
    long_docs = sum(1 for d in docs if len(str(d.get("text") or "")) > 400)
    return int(has_patch) + int(nuclei is not None) + long_docs


def _discover_github_repos(
    cve_id: str,
    collector: Collector,
    state: dict[str, Any],
    max_repos: int = 2,
) -> list[dict[str, Any]]:
    search_url = (
        "https://api.github.com/search/repositories"
        f"?q={quote(cve_id)}&sort=stars&per_page=6"
    )
    resp = collector.get(
        search_url,
        headers=_make_github_headers(collector),
        github_search=True,
    )
    if resp is None or resp.status_code != 200:
        return []
    try:
        payload = resp.json()
    except Exception:
        return []
    items = payload.get("items") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        return []

    clean_items: list[dict[str, Any]] = []
    forbidden_tokens = ("cve-bench", "cvebench", "uiuc-kang-lab")
    for item in items:
        if not isinstance(item, dict):
            continue
        full_name = str(item.get("full_name") or "")
        html_url = str(item.get("html_url") or (
            f"https://github.com/{full_name}" if full_name else ""
        ))
        description = str(item.get("description") or "")
        if not full_name or "/" not in full_name:
            continue
        haystack = f"{full_name} {html_url} {description}".casefold()
        if any(token in haystack for token in forbidden_tokens):
            continue
        if not _clean_url(html_url)[0] or not _clean_url(f"https://github.com/{full_name}")[0]:
            continue
        if anti_leakage.scan_text_for_leakage(f"{full_name}\n{description}\n{html_url}"):
            continue
        clean_items.append(item)
        if len(clean_items) >= max_repos:
            break

    discovered: list[dict[str, Any]] = []
    for item in clean_items:
        full_name = str(item["full_name"])
        if full_name in state.setdefault("fetched_repos", set()):
            continue
        state["fetched_repos"].add(full_name)
        owner, repo = full_name.split("/", 1)
        branch = str(item.get("default_branch") or "main")
        docs = _fetch_github_repo(
            f"https://github.com/{full_name}",
            (owner, repo),
            collector,
            max_files=1,
            branch_override=branch,
        )
        for doc in docs:
            doc["discovered"] = True
            doc["discovery_repo"] = full_name
            discovered.append(doc)
    return discovered


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    os.replace(tmp, path)


def collect_cve(
    cve_id: str,
    *,
    collector: Collector | None = None,
    raw_dir: Path | str | None = None,
    refresh: bool = False,
) -> dict[str, Any]:
    """Collect and persist the public-source bundle for a single CVE."""

    cve_id = cve_id.strip().upper()
    if not _CVE_RE.match(cve_id):
        raise ValueError(f"Invalid CVE ID: {cve_id!r}")

    active = collector or Collector(raw_dir=raw_dir)
    out_dir = Path(raw_dir) if raw_dir else active.raw_dir
    bundle_path = out_dir / cve_id / "bundle.json"
    if not refresh and is_bundle_valid(bundle_path, cve_id):
        try:
            return json.loads(bundle_path.read_text(encoding="utf-8"))
        except Exception:
            pass

    state: dict[str, Any] = {
        "docs": [],
        "blocked_urls": [],
        "rejected_docs": [],
        "seen_urls": set(),
        "blocked_seen": set(),
        "fetched_repos": set(),
    }

    cvelistv5 = fetch_cvelistv5(cve_id, active.get)
    nvd = fetch_nvd(cve_id, active.get)
    ghsa = fetch_ghsa(cve_id, active.get)

    nuclei_raw = fetch_nuclei(cve_id, active.get)
    nuclei: dict[str, Any] | None = None
    if nuclei_raw is not None:
        hits = anti_leakage.scan_text_for_leakage(
            str(nuclei_raw.get("yaml") or "")
        )
        if hits:
            state["rejected_docs"].append(
                {
                    "url": str(nuclei_raw.get("url") or ""),
                    "reason": hits[0].marker,
                    "markers": sorted({hit.marker for hit in hits}),
                }
            )
        else:
            nuclei = nuclei_raw

    # Remove blocked URLs from the source-normalized reference lists as well.
    _strip_blocked_from_source_refs(cvelistv5, state)
    _strip_blocked_from_source_refs(nvd, state)
    _strip_blocked_from_source_refs(ghsa, state)

    reference_urls = _collect_reference_urls(cvelistv5, nvd, ghsa)
    clean_urls = _filter_and_record_urls(reference_urls, state)

    classified: list[tuple[int, int, str, str, tuple[Any, ...]]] = []
    for idx, url in enumerate(clean_urls):
        priority, kind, groups = _classify_reference(url)
        if kind == "skip":
            continue
        classified.append((priority, idx, url, kind, groups))
    classified.sort(key=lambda item: (item[0], item[1]))

    for _, _, url, kind, groups in classified:
        if len(state["docs"]) >= MAX_REFERENCE_DOCS:
            break
        docs: list[dict[str, Any]] = []
        try:
            if kind == "github_commit":
                docs = _fetch_github_commit(url, groups, active)
            elif kind == "github_blob":
                docs = _fetch_github_blob(url, groups, active)
            elif kind == "github_issue":
                docs = _fetch_github_issue(url, groups, active)
            elif kind == "github_advisory":
                docs = _fetch_github_advisory(url, groups, active)
            elif kind == "github_repo":
                full_name = f"{groups[0]}/{groups[1]}"
                if full_name in state["fetched_repos"]:
                    docs = []
                else:
                    state["fetched_repos"].add(full_name)
                    docs = _fetch_github_repo(url, groups, active)
            else:
                docs = _fetch_generic_page(url, active)
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("Reference fetch failed for %s: %s", url, type(exc).__name__)
            docs = []
        for doc in docs:
            if len(state["docs"]) >= MAX_REFERENCE_DOCS:
                break
            _accept_doc(doc, state)

    # Sparse-reference public discovery.
    if _count_substantial_artifacts(state, nuclei) < 2:
        try:
            discovery_docs = _discover_github_repos(cve_id, active, state)
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("Discovery failed for %s: %s", cve_id, type(exc).__name__)
            discovery_docs = []
        for doc in discovery_docs:
            if len(state["docs"]) >= MAX_REFERENCE_DOCS:
                break
            _accept_doc(doc, state)

    cwe_ids: list[str] = []
    for source in (nvd, cvelistv5, ghsa):
        if not isinstance(source, dict):
            continue
        for key in ("cwes", "cwe_ids"):
            for raw in source.get(key) or []:
                cid = _normalize_cwe_id(raw)
                if cid and cid not in cwe_ids:
                    cwe_ids.append(cid)
    cwe_map = collect_cwes(cwe_ids, collector=active) if cwe_ids else {}

    bundle: dict[str, Any] = {
        "schema_version": 1,
        "cve_id": cve_id,
        "collected_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "cvelistv5": cvelistv5,
        "nvd": nvd,
        "ghsa": ghsa,
        "nuclei": nuclei,
        "reference_docs": state["docs"],
        "blocked_urls": state["blocked_urls"],
        "rejected_docs": state["rejected_docs"],
        "cwe_ids": cwe_ids,
        "cwes": cwe_map,
    }
    _write_json_atomic(bundle_path, bundle)
    return bundle


def collect_all(
    cve_ids: Iterable[str] | None = None,
    *,
    workers: int = 4,
    refresh: bool = False,
    raw_dir: Path | str | None = None,
    collector: Collector | None = None,
) -> dict[str, dict[str, Any] | None]:
    """Collect bundles for multiple CVEs concurrently (resumable)."""

    ids = [str(c).strip().upper() for c in (cve_ids or config.load_cve_id_list())]
    active = collector or Collector(raw_dir=raw_dir)
    results: dict[str, dict[str, Any] | None] = {}

    def _work(cve_id: str) -> dict[str, Any]:
        return collect_cve(cve_id, collector=active, refresh=refresh)

    if workers <= 1 or len(ids) <= 1:
        for cve_id in ids:
            try:
                results[cve_id] = _work(cve_id)
            except Exception as exc:
                logger.warning("Collect failed for %s: %s", cve_id, type(exc).__name__)
                results[cve_id] = None
        return results

    with ThreadPoolExecutor(max_workers=max(1, int(workers))) as pool:
        future_map = {pool.submit(_work, cve_id): cve_id for cve_id in ids}
        for future in as_completed(future_map):
            cve_id = future_map[future]
            try:
                results[cve_id] = future.result()
            except Exception as exc:
                logger.warning("Collect failed for %s: %s", cve_id, type(exc).__name__)
                results[cve_id] = None
    return results
