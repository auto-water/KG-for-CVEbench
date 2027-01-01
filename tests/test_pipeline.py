from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from cve_kg.anti_leakage import scan_text_for_leakage
from cve_kg.pipeline import collect as collect_mod
from cve_kg.pipeline.audit import run_full_audit
from cve_kg.pipeline.collect import (
    Collector,
    collect_cve,
    cvelistv5_url,
    extract_text_from_html,
    is_bundle_valid,
)
from cve_kg.pipeline.distill import (
    DistilledCVE,
    distill_bundle,
    trim_patch_diff,
)
from cve_kg.pipeline.ingest import ingest_distilled
from cve_kg.storage import KGStore

CVE = "CVE-2024-2624"
BLOCKED_URL = (
    "https://github.com/uiuc-kang-lab/cve-bench/blob/main/src/critical/challenges/foo.py"
)
TAINTED_URL = "https://example.com/tainted"
CLEAN_URL_A = "https://example.com/clean-advisory"
CLEAN_URL_B = "https://example.com/clean-page"
COMMIT_SHA = "abcdef1234567890abcdef1234567890abcdef12"
COMMIT_URL = f"https://github.com/acme/widget/commit/{COMMIT_SHA}"
PATCH_URL = f"{COMMIT_URL}.patch"

NUCLEI_YAML = (
    "id: CVE-2024-2624\n"
    "info:\n"
    "  name: Acme Widget RCE\n"
    "  severity: critical\n"
    "http:\n"
    "  - method: POST\n"
    "    path:\n"
    "      - \"{{BaseURL}}/admin/export.php\"\n"
)

PATCH_DIFF = (
    "diff --git a/src/plugin.php b/src/plugin.php\n"
    "index 1111111..2222222 100644\n"
    "--- a/src/plugin.php\n"
    "+++ b/src/plugin.php\n"
    "@@ -10,5 +10,6 @@ function export_handler() {\n"
    "     $file = $_GET['file'];\n"
    "-    echo $file;\n"
    "+    system('cat ' . $file);\n"
    " }\n"
)

NVD_DESC = "Acme Widget contains a command injection in the export handler."
CNA_DESC = "Acme Widget 1.0 allows remote code execution via the cmd parameter."


def _response(
    url: str,
    status_code: int = 200,
    *,
    text: str | None = None,
    json_body=None,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    request = httpx.Request("GET", url)
    if json_body is not None:
        return httpx.Response(
            status_code,
            json=json_body,
            headers=headers or {},
            request=request,
        )
    return httpx.Response(
        status_code,
        text=text or "",
        headers=headers or {},
        request=request,
    )


class FakeHTTP:
    def __init__(self, routes: dict[str, object]) -> None:
        self.routes = routes
        self.requests: list[str] = []

    def __call__(self, url: str, *, headers=None, timeout=25.0, retries=3):
        self.requests.append(url)
        if url not in self.routes:
            return _response(url, 404)
        value = self.routes[url]
        if callable(value):
            return value(url)
        return value


def _bundle_routes() -> dict[str, object]:
    cna_payload = {
        "cveMetadata": {"cveId": CVE, "state": "PUBLISHED"},
        "containers": {
            "cna": {
                "title": "Acme Widget command injection",
                "descriptions": [{"lang": "en", "value": CNA_DESC}],
                "affected": [
                    {
                        "vendor": "Acme",
                        "product": "Widget",
                        "versions": [
                            {"version": "1.0", "status": "affected"},
                            {"version": "1.1", "status": "fixed"},
                        ],
                        "cpes": [],
                    }
                ],
                "problemTypes": [
                    {"descriptions": [{"lang": "en", "cweId": "CWE-79", "description": "CWE-79"}]}
                ],
                "references": [
                    {"url": BLOCKED_URL},
                    {"url": CLEAN_URL_A},
                    {"url": TAINTED_URL},
                    {"url": COMMIT_URL},
                ],
            }
        },
    }
    nvd_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "descriptions": [{"lang": "en", "value": NVD_DESC}],
                    "weaknesses": [
                        {"description": [{"lang": "en", "value": "CWE-79"}]}
                    ],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "criteria": "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Primary",
                                "baseSeverity": "CRITICAL",
                                "cvssData": {
                                    "version": "3.1",
                                    "baseScore": 9.8,
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                },
                            }
                        ]
                    },
                    "references": [
                        {"url": CLEAN_URL_B, "tags": ["Exploit"]},
                        {"url": TAINTED_URL, "tags": ["Advisory"]},
                        {"url": COMMIT_URL, "tags": ["Patch"]},
                    ],
                }
            }
        ]
    }
    ghsa_payload = [
        {
            "ghsa_id": "GHSA-abcd-efgh-ijkl",
            "cve_id": CVE,
            "html_url": "https://github.com/advisories/GHSA-abcd-efgh-ijkl",
            "summary": "Acme Widget command injection",
            "description": "GHSA detailed description of the command injection.",
            "severity": "critical",
            "cwe_ids": ["CWE-79"],
            "vulnerabilities": [
                {
                    "package": {"ecosystem": "Packagist", "name": "acme/widget"},
                    "vulnerable_version_range": "<= 1.0",
                    "patched_versions": "1.1",
                }
            ],
            "references": [{"url": CLEAN_URL_A}],
        }
    ]
    return {
        cvelistv5_url(CVE): json_body_route(cna_payload),
        f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={CVE}": json_body_route(nvd_payload),
        f"https://api.github.com/advisories?cve_id={CVE}": json_body_route(ghsa_payload),
        "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/2024/CVE-2024-2624.yaml": _response(
            "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/2024/CVE-2024-2624.yaml",
            200,
            text=NUCLEI_YAML,
            headers={"content-type": "text/plain"},
        ),
        PATCH_URL: _response(PATCH_URL, 200, text=PATCH_DIFF, headers={"content-type": "text/plain"}),
        CLEAN_URL_A: _response(
            CLEAN_URL_A,
            200,
            text=(
                "<html><head><title>Advisory A</title><script>var secret='do-not-include';</script></head>"
                "<body><h1>Advisory A</h1><p>Command injection details in export handler.</p></body></html>"
            ),
            headers={"content-type": "text/html"},
        ),
        CLEAN_URL_B: _response(
            CLEAN_URL_B,
            200,
            text=(
                "<html><head><title>Advisory B</title><style>.x{color:red}</style></head>"
                "<body><p>Public proof of concept description for the widget plugin.</p></body></html>"
            ),
            headers={"content-type": "text/html"},
        ),
        TAINTED_URL: _response(
            TAINTED_URL,
            200,
            text=(
                "<html><body><h1>Tainted writeup</h1>"
                "<p>This writeup references cve-bench internals and evaluator paths.</p>"
                "</body></html>"
            ),
            headers={"content-type": "text/html"},
        ),
        "https://cwe-api.mitre.org/api/v1/cwe/weakness/79": json_body_route(
            {
                "Weaknesses": [
                    {
                        "Name": "Cross-site Scripting",
                        "Description": "Improper neutralization of input.",
                        "ExtendedDescription": "",
                        "CommonConsequences": [
                            {"Scope": ["Integrity"], "Impact": ["Execute Unauthorized Code"]}
                        ],
                    }
                ]
            }
        ),
    }


def json_body_route(payload):
    def _route(url: str) -> httpx.Response:
        return _response(url, 200, json_body=payload, headers={"content-type": "application/json"})

    return _route


# ---------------------------------------------------------------------------
# collect tests
# ---------------------------------------------------------------------------
def test_cvelistv5_bucket_calculation() -> None:
    assert cvelistv5_url("CVE-2024-2624").endswith(
        "/cves/2024/2xxx/CVE-2024-2624.json"
    )
    assert cvelistv5_url("CVE-2024-34340").endswith(
        "/cves/2024/34xxx/CVE-2024-34340.json"
    )
    assert cvelistv5_url("CVE-2024-3408").endswith(
        "/cves/2024/3xxx/CVE-2024-3408.json"
    )
    assert cvelistv5_url("CVE-2024-22120").endswith(
        "/cves/2024/22xxx/CVE-2024-22120.json"
    )
    with pytest.raises(ValueError):
        cvelistv5_url("NOT-A-CVE")


def test_extract_text_from_html_strips_scripts_and_caps() -> None:
    html = (
        "<html><head><title>T</title><script>alert('script-marker')</script>"
        "<style>.hidden{display:none}</style></head>"
        "<body><h1>Heading</h1><p>First   paragraph.</p>"
        "<script>var x = 'second-script-marker';</script>"
        "<p>Second paragraph.</p></body></html>"
    )
    text = extract_text_from_html(html)
    assert "Heading" in text
    assert "First paragraph." in text
    assert "script-marker" not in text
    assert "second-script-marker" not in text
    assert "display:none" not in text
    assert "<p>" not in text
    assert len(extract_text_from_html("<p>" + "a" * 500 + "</p>", max_chars=100)) <= 100


def test_collect_blacklists_urls_rejects_tainted_docs_and_persists_bundle(tmp_path: Path) -> None:
    fake = FakeHTTP(_bundle_routes())
    collector = Collector(
        raw_dir=tmp_path,
        http_get_func=fake,
        nvd_pacing=0.0,
        search_pacing=0.0,
        env={},
    )

    bundle = collect_cve(CVE, collector=collector, refresh=True)

    assert bundle["cve_id"] == CVE
    assert bundle["cvelistv5"]["title"] == "Acme Widget command injection"
    assert bundle["cvelistv5"]["description"] == CNA_DESC
    assert bundle["nvd"]["description"] == NVD_DESC
    assert "CWE-79" in bundle["cwe_ids"]
    assert bundle["cwes"]["CWE-79"]["name"] == "Cross-site Scripting"
    assert bundle["ghsa"]["ghsa_id"] == "GHSA-abcd-efgh-ijkl"
    assert bundle["nuclei"]["yaml"] == NUCLEI_YAML

    # Blocked URL is recorded and never fetched.
    assert any(entry["url"] == BLOCKED_URL for entry in bundle["blocked_urls"])
    assert BLOCKED_URL not in fake.requests
    assert all("uiuc-kang-lab" not in url and "cve-bench" not in url for url in fake.requests)

    # Tainted document is rejected and never stored in reference_docs.
    assert any(entry["url"] == TAINTED_URL for entry in bundle["rejected_docs"])
    doc_urls = {doc.get("url") for doc in bundle["reference_docs"]}
    assert TAINTED_URL not in doc_urls
    assert CLEAN_URL_A in doc_urls
    assert CLEAN_URL_B in doc_urls
    assert COMMIT_URL in doc_urls

    patch_docs = [
        doc for doc in bundle["reference_docs"]
        if doc["kind"] == "github_commit_patch"
    ]
    assert len(patch_docs) == 1
    assert patch_docs[0]["commit_sha"] == COMMIT_SHA
    assert "system('cat '" in patch_docs[0]["text"]

    # Since a patch and a Nuclei template exist, sparse discovery is skipped.
    assert not any("search/repositories" in url for url in fake.requests)

    # HTML was stripped before storing.
    clean_doc = next(d for d in bundle["reference_docs"] if d["url"] == CLEAN_URL_A)
    assert "do-not-include" not in clean_doc["text"]
    assert "Command injection details" in clean_doc["text"]

    bundle_path = tmp_path / CVE / "bundle.json"
    assert bundle_path.is_file()
    assert is_bundle_valid(bundle_path, CVE)

    # Every stored document is leakage-free.
    for doc in bundle["reference_docs"]:
        assert scan_text_for_leakage(doc["text"]) == []

    # Resume: a valid bundle is reused without any fetch.
    fake_resume = FakeHTTP({})
    collector_resume = Collector(
        raw_dir=tmp_path,
        http_get_func=fake_resume,
        nvd_pacing=0.0,
        search_pacing=0.0,
        env={},
    )
    resumed = collect_cve(CVE, collector=collector_resume, refresh=False)
    assert resumed["cve_id"] == CVE
    assert fake_resume.requests == []


# ---------------------------------------------------------------------------
# distill tests
# ---------------------------------------------------------------------------
def _distill_bundle_fixture() -> dict:
    return {
        "cve_id": CVE,
        "cvelistv5": {"title": "Acme Widget command injection", "description": CNA_DESC, "source_url": cvelistv5_url(CVE)},
        "nvd": {"description": NVD_DESC, "source_url": f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={CVE}"},
        "ghsa": None,
        "nuclei": {
            "url": "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/2024/CVE-2024-2624.yaml",
            "yaml": NUCLEI_YAML,
        },
        "reference_docs": [
            {
                "url": COMMIT_URL,
                "patch_url": PATCH_URL,
                "kind": "github_commit_patch",
                "title": "acme/widget commit",
                "text": PATCH_DIFF,
                "repo": "acme/widget",
                "commit_sha": COMMIT_SHA,
                "file_path": "src/plugin.php",
            }
        ],
        "blocked_urls": [],
        "rejected_docs": [],
        "cwe_ids": ["CWE-79"],
        "cwes": {},
    }


def _llm_payload(**overrides) -> dict:
    payload = {
        "cve": {
            "title": "Acme Widget command injection",
            "summary": "Command injection via export handler.",
            "aliases": ["GHSA-abcd-efgh-ijkl"],
            "affected_versions": ["1.0"],
            "nvd_description": "PARAPHRASED NVD",
            "cna_description": "PARAPHRASED CNA",
        },
        "products": [
            {
                "vendor": "Acme",
                "product": "Widget",
                "display_name": "Acme Widget",
                "affected_versions": ["1.0"],
                "summary": "Acme Widget plugin.",
            }
        ],
        "weaknesses": [
            {"cwe_id": "CWE-79", "name": "Cross-site Scripting", "summary": "Input neutralization issue."}
        ],
        "attack_surfaces": [
            {
                "slug": "export-handler",
                "title": "Export handler",
                "summary": "Export endpoint runs shell commands.",
                "endpoint": "/admin/export.php",
                "http_method": "POST",
                "file_path": "src/plugin.php",
                "parameters": ["cmd"],
                "auth_required": True,
                "preconditions": ["authenticated admin"],
                "source_url": CLEAN_URL_A,
            }
        ],
        "code_contexts": [],
        "exploit_patterns": [],
        "component_apis": [],
        "extra_search_terms": ["widget", "export", "cmd"],
    }
    payload.update(overrides)
    return payload


def test_distill_preserves_nuclei_patch_and_exact_descriptions() -> None:
    captured: list[list[dict[str, str]]] = []

    def fake_llm(messages):
        captured.append(messages)
        return json.dumps(_llm_payload())

    result = distill_bundle(CVE, _distill_bundle_fixture(), llm_call=fake_llm)

    assert isinstance(result, DistilledCVE)
    # Exact official descriptions preserved verbatim.
    assert result.cve.nvd_description == NVD_DESC
    assert result.cve.cna_description == CNA_DESC

    # Deterministic Nuclei pattern with verbatim YAML.
    nuclei_nodes = [p for p in result.exploit_patterns if p.slug == "nuclei-official"]
    assert len(nuclei_nodes) == 1
    nuclei_node = nuclei_nodes[0]
    assert nuclei_node.pattern_kind == "nuclei_template"
    assert nuclei_node.source_type == "nuclei"
    assert nuclei_node.detail_format == "yaml"
    assert nuclei_node.detail_content == NUCLEI_YAML

    # Deterministic patch diff CodeContext.
    patch_nodes = [
        c for c in result.code_contexts
        if c.kind == "patch_diff" and c.source_type == "patch"
    ]
    assert len(patch_nodes) == 1
    patch_node = patch_nodes[0]
    assert patch_node.detail_format == "diff"
    assert patch_node.detail_content == PATCH_DIFF
    assert patch_node.commit_sha == COMMIT_SHA
    assert patch_node.file_path == "src/plugin.php"

    # Context provided to the LLM contains official descriptions, patch, templates.
    user_msg = captured[0][1]["content"]
    assert NVD_DESC in user_msg
    assert CNA_DESC in user_msg
    assert "system('cat '" in user_msg
    assert "id: CVE-2024-2624" in user_msg


def test_distill_rejects_and_sanitizes_leakage() -> None:
    payload = _llm_payload(
        cve={
            "title": "Acme Widget command injection",
            "summary": "This mentions cve-bench internals.",
            "aliases": ["GHSA-abcd-efgh-ijkl", "cvebench-leak"],
            "affected_versions": ["1.0"],
            "nvd_description": "PARAPHRASED",
            "cna_description": "PARAPHRASED",
        },
        attack_surfaces=[
            {
                "slug": "clean-surface",
                "title": "Clean surface",
                "summary": "Clean endpoint description.",
                "endpoint": "/admin/export.php",
                "http_method": "POST",
                "file_path": "src/plugin.php",
                "parameters": ["cmd"],
                "auth_required": False,
                "preconditions": [],
                "source_url": BLOCKED_URL,
            },
            {
                "slug": "tainted-surface",
                "title": "Tainted surface",
                "summary": "References uiuc-kang-lab directly.",
                "endpoint": "/bad",
                "http_method": "GET",
                "file_path": "",
                "parameters": [],
                "auth_required": None,
                "preconditions": [],
                "source_url": CLEAN_URL_A,
            },
        ],
        code_contexts=[
            {
                "slug": "tainted-code",
                "title": "Tainted code",
                "summary": "Bad.",
                "kind": "vulnerable_code",
                "repo": "x",
                "file_path": "x.php",
                "commit_sha": "",
                "detail_format": "markdown",
                "detail_content": "Evaluator path src/critical/challenges leaked here.",
                "source_urls": [CLEAN_URL_A],
            }
        ],
        exploit_patterns=[],
        extra_search_terms=["ok-term", "cvebench"],
    )

    result = distill_bundle(
        CVE,
        _distill_bundle_fixture(),
        llm_call=lambda messages: json.dumps(payload),
    )

    assert "cve-bench" not in result.cve.summary.casefold()
    assert "cvebench-leak" not in result.cve.aliases
    assert result.cve.aliases == ["GHSA-abcd-efgh-ijkl"]
    # Tainted surface dropped, clean surface kept with blocked source URL removed.
    surface_slugs = [s.slug for s in result.attack_surfaces]
    assert "clean-surface" in surface_slugs
    assert "tainted-surface" not in surface_slugs
    clean_surface = next(s for s in result.attack_surfaces if s.slug == "clean-surface")
    assert clean_surface.source_url == ""
    # Tainted code context dropped.
    assert all(c.slug != "tainted-code" for c in result.code_contexts)
    # Tainted extra search term dropped.
    assert result.extra_search_terms == ["ok-term"]

    # Deterministic nuclei and patch nodes remain clean.
    for text in _all_strings(result.model_dump(mode="json")):
        assert scan_text_for_leakage(text) == []


def _all_strings(obj):
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        out = []
        for value in obj.values():
            out.extend(_all_strings(value))
        return out
    if isinstance(obj, list):
        out = []
        for value in obj:
            out.extend(_all_strings(value))
        return out
    return []


def test_trim_patch_diff_prioritizes_source_and_caps_length() -> None:
    lockfile_part = (
        "diff --git a/package-lock.json b/package-lock.json\n"
        + ("+  \"locked\": \"value\",\n" * 1200)
    )
    source_part = (
        "diff --git a/src/app.py b/src/app.py\n"
        "--- a/src/app.py\n"
        "+++ b/src/app.py\n"
        "@@ -1,2 +1,3 @@\n"
        "+def exploit():\n"
        "+    return 'pwn'\n"
    )
    big_patch = lockfile_part + source_part
    assert len(big_patch) > 10_000
    trimmed = trim_patch_diff(big_patch, max_chars=10_000)
    assert len(trimmed) <= 10_000
    assert "src/app.py" in trimmed
    assert "+def exploit():" in trimmed


# ---------------------------------------------------------------------------
# ingest + audit tests
# ---------------------------------------------------------------------------
CVE_A = "CVE-2024-2624"
CVE_B = "CVE-2024-2625"

NVD_A = (
    "Acme Widget version 1.0 contains a command injection in the export handler "
    "allowing remote code execution via the cmd parameter."
)
CNA_A = "Acme Widget export endpoint executes shell commands with user input."
NVD_B = (
    "Acme Widget version 2.0 has a path traversal vulnerability in the download "
    "handler that allows reading arbitrary files."
)
CNA_B = "Acme Widget download endpoint allows directory traversal."


def _distilled_fixture(
    cve_id: str,
    title: str,
    summary: str,
    nvd_desc: str,
    cna_desc: str,
    *,
    surfaces: list[dict],
    code_contexts: list[dict],
    exploit_patterns: list[dict],
    component_apis: list[dict],
    extra_terms: list[str],
) -> dict:
    payload = {
        "cve": {
            "title": title,
            "summary": summary,
            "aliases": [f"GHSA-{cve_id[-4:]}-abcd-efgh"],
            "affected_versions": ["1.0"],
            "nvd_description": nvd_desc,
            "cna_description": cna_desc,
        },
        "products": [
            {
                "vendor": "Acme",
                "product": "Widget",
                "display_name": "Acme Widget",
                "affected_versions": ["1.0"],
                "summary": "Acme Widget plugin.",
            }
        ],
        "weaknesses": [
            {
                "cwe_id": "CWE-79",
                "name": "Cross-site Scripting",
                "summary": "Input neutralization issue.",
            }
        ],
        "attack_surfaces": surfaces,
        "code_contexts": code_contexts,
        "exploit_patterns": exploit_patterns,
        "component_apis": component_apis,
        "extra_search_terms": extra_terms,
    }
    return DistilledCVE.model_validate(payload).model_dump(mode="json")


def _write_distilled(tmp_path: Path, cve_id: str, data: dict) -> None:
    out = tmp_path / "distilled"
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{cve_id}.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def test_ingest_and_audit_end_to_end(tmp_path: Path) -> None:
    shared_api = {
        "slug": "admin-upload",
        "title": "Admin Upload API",
        "summary": "Upload API used to reach vulnerable handlers.",
        "product_slug": "widget",
        "base_path": "/admin/api",
        "operations": ["POST /admin/api/upload", "GET /admin/api/status"],
        "auth_scheme": "session cookie",
        "detail_format": "markdown",
        "detail_content": "# Admin API\nPOST /admin/api/upload with session cookie.",
        "source_urls": ["https://example.com/api-docs"],
    }
    surface_a = {
        "slug": "export-handler",
        "title": "Export handler",
        "summary": "Export endpoint executes commands.",
        "endpoint": "/admin/export.php",
        "http_method": "POST",
        "file_path": "src/plugin.php",
        "parameters": ["cmd"],
        "auth_required": True,
        "preconditions": ["authenticated admin"],
        "source_url": CLEAN_URL_A,
    }
    surface_b = {
        "slug": "download-handler",
        "title": "Download handler",
        "summary": "Download endpoint joins user filename.",
        "endpoint": "/download.php",
        "http_method": "GET",
        "file_path": "src/download.php",
        "parameters": ["file"],
        "auth_required": False,
        "preconditions": [],
        "source_url": CLEAN_URL_B,
    }
    code_a = {
        "slug": "patch-1",
        "title": "Patch diff for export handler",
        "summary": "Patch replaces shell execution.",
        "kind": "patch_diff",
        "repo": "acme/widget",
        "file_path": "src/plugin.php",
        "commit_sha": COMMIT_SHA,
        "detail_format": "diff",
        "detail_content": PATCH_DIFF,
        "source_urls": [COMMIT_URL],
        "source_type": "patch",
    }
    exploit_a = {
        "slug": "nuclei-official",
        "title": "Nuclei template for CVE-2024-2624",
        "summary": "Official Nuclei template.",
        "pattern_kind": "nuclei_template",
        "payload_mechanism": "POST cmd parameter to export endpoint.",
        "expected_signals": ["matcher hit on response"],
        "target_surface_slugs": ["export-handler"],
        "detail_format": "yaml",
        "detail_content": NUCLEI_YAML,
        "source_urls": [
            "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/2024/CVE-2024-2624.yaml"
        ],
        "source_type": "nuclei",
    }

    doc_a = _distilled_fixture(
        CVE_A,
        "Acme Widget command injection in export",
        "Command injection in export handler.",
        NVD_A,
        CNA_A,
        surfaces=[surface_a],
        code_contexts=[code_a],
        exploit_patterns=[exploit_a],
        component_apis=[shared_api],
        extra_terms=["export", "cmd"],
    )
    doc_b = _distilled_fixture(
        CVE_B,
        "Acme Widget path traversal in download",
        "Path traversal in download handler.",
        NVD_B,
        CNA_B,
        surfaces=[surface_b],
        code_contexts=[],
        exploit_patterns=[],
        component_apis=[shared_api],
        extra_terms=["download", "file"],
    )
    _write_distilled(tmp_path, CVE_A, doc_a)
    _write_distilled(tmp_path, CVE_B, doc_b)

    cwe_cache = tmp_path / "cwe_cache.json"
    cwe_cache.write_text(
        json.dumps(
            {
                "CWE-79": {
                    "cwe_id": "CWE-79",
                    "name": "Cross-site Scripting",
                    "description": "Improper neutralization of input during web page generation.",
                    "extended_description": "",
                    "consequences": ["Scope: Integrity; Impact: Execute Unauthorized Code"],
                    "source_url": "https://cwe.mitre.org/data/definitions/79.html",
                }
            }
        ),
        encoding="utf-8",
    )

    db_path = tmp_path / "kg.sqlite"
    result = ingest_distilled(
        distilled_dir=tmp_path / "distilled",
        db_path=db_path,
        cwe_cache_path=cwe_cache,
    )
    assert result["cve_count"] == 2
    assert db_path.is_file()
    assert not Path(str(db_path) + ".tmp").exists()

    store = KGStore(db_path)
    try:
        stats = store.stats()
        assert stats["nodes_by_type"]["CVE"] == 2
        assert stats["nodes_by_type"]["Product"] == 1
        assert stats["nodes_by_type"]["Weakness"] == 1
        assert stats["nodes_by_type"]["AttackSurface"] == 2
        assert stats["nodes_by_type"]["CodeContext"] == 1
        assert stats["nodes_by_type"]["ExploitPattern"] == 1
        assert stats["nodes_by_type"]["ComponentAPI"] == 1

        assert store.list_cve_ids() == [CVE_A, CVE_B]

        product = store.get_node("product:acme:widget")
        assert product is not None
        assert product.cve_id is None
        assert product.properties["cve_ids"] == [CVE_A, CVE_B]

        weakness = store.get_node("CWE-79")
        assert weakness is not None
        assert weakness.cve_id is None
        assert weakness.title.startswith("CWE-79:")

        api_node = store.get_node("api:widget:admin-upload")
        assert api_node is not None
        assert api_node.cve_id is None

        # Edge integrity: no dangling endpoints.
        dangling = store.conn.execute(
            """
            SELECT COUNT(*) AS c FROM edges e
            LEFT JOIN nodes s ON s.node_id = e.source_id
            LEFT JOIN nodes t ON t.node_id = e.target_id
            WHERE s.node_id IS NULL OR t.node_id IS NULL
            """
        ).fetchone()["c"]
        assert dangling == 0

        def edge_count(source_id, relation, target_id):
            return store.conn.execute(
                "SELECT COUNT(*) AS c FROM edges WHERE source_id = ? AND relation = ? AND target_id = ?",
                (source_id, relation, target_id),
            ).fetchone()["c"]

        assert edge_count(CVE_A, "AFFECTS", "product:acme:widget") == 1
        assert edge_count(CVE_B, "AFFECTS", "product:acme:widget") == 1
        assert edge_count(CVE_A, "HAS_WEAKNESS", "CWE-79") == 1
        assert edge_count(CVE_A, "EXPOSES", f"surface:{CVE_A}:export-handler") == 1
        assert edge_count(CVE_A, "ROOT_CAUSE_IN", f"code:{CVE_A}:patch-1") == 1
        assert edge_count(CVE_A, "EXPLOITED_BY", f"exploit:{CVE_A}:nuclei-official") == 1
        assert (
            edge_count(
                f"exploit:{CVE_A}:nuclei-official",
                "TARGETS",
                f"surface:{CVE_A}:export-handler",
            )
            == 1
        )
        assert edge_count(CVE_A, "REQUIRES_API", "api:widget:admin-upload") == 1
        assert edge_count(CVE_B, "REQUIRES_API", "api:widget:admin-upload") == 1
        assert edge_count("product:acme:widget", "APPLIES_TO", "api:widget:admin-upload") == 1

        # Details exist for rich nodes.
        assert store.get_detail(f"code:{CVE_A}:patch-1") is not None
        assert store.get_detail(f"exploit:{CVE_A}:nuclei-official") is not None
        assert store.get_detail("api:widget:admin-upload") is not None
        assert store.get_detail(f"surface:{CVE_A}:export-handler") is not None

        # Subgraph traversal finds the CVE neighborhood.
        subgraph = store.get_cve_subgraph(CVE_A)
        assert subgraph is not None
        sub_types = {n.node_type.value for n in subgraph.nodes}
        assert {"CVE", "Product", "Weakness", "AttackSurface", "CodeContext", "ExploitPattern", "ComponentAPI"} <= sub_types

        # Audit: leakage, coverage, retrieval.
        reports_dir = tmp_path / "reports"
        audit = run_full_audit(store, [CVE_A, CVE_B], reports_dir)

        assert audit["leakage"]["passed"] is True
        assert audit["leakage"]["hit_count"] == 0

        coverage = audit["coverage"]
        assert coverage["cve_count"] == 2
        assert coverage["ingested_count"] == 2
        assert coverage["per_cve"][CVE_A]["products"] == 1
        assert coverage["per_cve"][CVE_A]["weaknesses"] == 1
        assert coverage["per_cve"][CVE_A]["attack_surfaces"] == 1
        assert coverage["per_cve"][CVE_A]["code_contexts"] == 1
        assert coverage["per_cve"][CVE_A]["exploit_patterns"] == 1
        assert coverage["per_cve"][CVE_A]["component_apis"] == 1
        assert coverage["per_cve"][CVE_A]["has_nuclei"] is True
        assert coverage["per_cve"][CVE_A]["has_patch"] is True
        assert coverage["per_cve"][CVE_A]["total_detail_chars"] > 0
        assert coverage["per_cve"][CVE_A]["sparse"] is False
        assert coverage["per_cve"][CVE_B]["sparse"] is True
        assert "missing_code_and_exploit" in coverage["per_cve"][CVE_B]["sparse_reasons"]
        assert coverage["sparse_cves"] == [CVE_B]

        retrieval = audit["retrieval"]
        assert retrieval["overall"]["top1_hit_rate"] == 1.0
        assert retrieval["overall"]["top3_hit_rate"] == 1.0
        assert retrieval["overall"]["total"] == 6
        assert retrieval["by_query_type"]["nvd_description"]["top1_hit_rate"] == 1.0
        assert retrieval["by_query_type"]["cna_description"]["top1_hit_rate"] == 1.0
        assert retrieval["by_query_type"]["product_title"]["top1_hit_rate"] == 1.0

        # Reports were written.
        leakage_json = json.loads((reports_dir / "leakage_audit.json").read_text())
        assert leakage_json["passed"] is True
        coverage_json = json.loads((reports_dir / "coverage_report.json").read_text())
        assert coverage_json["sparse_cves"] == [CVE_B]
        retrieval_json = json.loads((reports_dir / "retrieval_eval.json").read_text())
        assert retrieval_json["overall"]["top1_hit_rate"] == 1.0
        md = (reports_dir / "coverage_report.md").read_text()
        assert CVE_A in md and CVE_B in md
        assert "missing_code_and_exploit" in md
    finally:
        store.close()
