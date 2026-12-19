"""Unit tests for ShipGate auditors, remediation, and ASI Interactive Cards."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import httpx
import pytest

SRC_DIR = Path(__file__).resolve().parents[1]
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from shipgate.cards import (
    audit_input_form,
    bundle_review,
    card_message,
    finding_detail,
    findings_carousel,
    parse_user_input,
)
from shipgate.live_probe import probe_live_endpoint
from shipgate.models import AuditTarget
from shipgate.remediation import aggregate_report, render_launch_bundle
from shipgate.repo_auditor import (
    inspect_github_repo,
    parse_package_json,
    parse_pyproject_toml,
    parse_requirements_txt,
)


def test_target_normalization() -> None:
    t = AuditTarget(repo="https://github.com/octocat/Hello-World.git/", live_url="example.com")
    assert t.normalized_repo() == "octocat/Hello-World"
    assert t.normalized_url() == "https://example.com"


def test_dependency_parsers() -> None:
    reqs = parse_requirements_txt("# comment\nfastapi==0.115.0\nuagents>=0.25.5\n-r base.txt\n")
    assert reqs == [("fastapi", "0.115.0"), ("uagents", None)]

    pyp = parse_pyproject_toml('[project]\ndependencies = [\n  "httpx>=0.28.0",\n  "pydantic==2.10.0",\n]\n')
    assert pyp == [("httpx", None), ("pydantic", "2.10.0")]

    pkg = parse_package_json('{"dependencies": {"next": "^15.1.0", "zod": "3.24.1"}, "devDependencies": {"vitest": "~2.1.0"}}')
    assert ("next", None) in pkg and ("zod", "3.24.1") in pkg and ("vitest", None) in pkg


def test_repo_inspector_flags_secrets_and_osv_cves() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/repos/acme/risky"):
            return httpx.Response(200, json={"default_branch": "main", "license": None, "stargazers_count": 3})
        if "/contents?ref=main" in url:
            return httpx.Response(
                200,
                json=[
                    {"name": ".env", "type": "file"},
                    {"name": "requirements.txt", "type": "file"},
                ],
            )
        if url.endswith("/requirements.txt"):
            return httpx.Response(200, text="requests==2.19.0\n")
        if url == "https://api.osv.dev/v1/querybatch":
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-9wx4-h78v-vm56"}]}]})
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await inspect_github_repo("audit1", AuditTarget(repo="acme/risky"), client=client)

    payload = asyncio.run(_run())
    ids = {f.id: f.severity for f in payload.findings}
    assert ids["repo_sensitive_files"] == "CRITICAL"
    assert ids["repo_missing_readme"] == "CRITICAL"
    assert ids["repo_osv_vulnerabilities"] == "CRITICAL"
    assert ids["repo_missing_license"] == "WARN"
    assert ids["repo_missing_security_policy"] == "WARN"


def test_license_noassertion_is_warn_not_pass() -> None:
    """Tester feedback (v2): SPDX NOASSERTION must be WARN, not green PASS."""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/repos/acme/tapetum-like"):
            return httpx.Response(
                200,
                json={
                    "default_branch": "main",
                    "license": {"spdx_id": "NOASSERTION"},
                    "stargazers_count": 3,
                },
            )
        if "/contents?ref=main" in url:
            return httpx.Response(
                200,
                json=[
                    {"name": "README.md", "type": "file"},
                    {"name": "LICENSE", "type": "file"},
                ],
            )
        if url.endswith("/README.md"):
            return httpx.Response(200, text="Install with pip install . and run pytest. " * 20)
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await inspect_github_repo("audit-noassertion", AuditTarget(repo="acme/tapetum-like"), client=client)

    payload = asyncio.run(_run())
    ids = {f.id: f.severity for f in payload.findings}
    assert "repo_license_ok" not in ids
    assert ids["repo_license_unrecognized"] == "WARN"


def test_osv_no_pinned_deps_and_query_failure_are_warn() -> None:
    """Tester feedback (v2): repos without requirements.txt must still get an OSV row."""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/repos/acme/unpinned"):
            return httpx.Response(200, json={"default_branch": "main", "license": {"spdx_id": "MIT"}})
        if "/contents?ref=main" in url:
            return httpx.Response(200, json=[{"name": "pyproject.toml", "type": "file"}])
        if url.endswith("/pyproject.toml"):
            return httpx.Response(200, text='[project]\ndependencies = ["httpx>=0.28.0"]\n')
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await inspect_github_repo("audit-unpinned", AuditTarget(repo="acme/unpinned"), client=client)

    payload = asyncio.run(_run())
    ids = {f.id: f.severity for f in payload.findings}
    assert "repo_osv_clean" not in ids
    assert ids["repo_osv_no_pinned_deps"] == "WARN"


def test_live_probe_and_mcp_discovery() -> None:
    html = """
    <html><head>
      <title>Demo App</title>
      <meta name="description" content="ShipGate demo" />
      <meta property="og:title" content="Demo" />
    </head><body>ok</body></html>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        u = str(request.url)
        if u == "https://demo.example.com/":
            return httpx.Response(
                200,
                text=html,
                headers={"Content-Type": "text/html", "Strict-Transport-Security": "max-age=31536000"},
            )
        if u == "https://demo.example.com/mcp":
            return httpx.Response(200, json={"protocol": "mcp"})
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await probe_live_endpoint(
                "audit2",
                AuditTarget(live_url="https://demo.example.com/", profile="mcp"),
                client=client,
            )

    payload = asyncio.run(_run())
    ids = {f.id: f.severity for f in payload.findings}
    assert ids["live_http_ok"] == "PASS"
    assert ids["live_missing_security_headers"] == "WARN"
    assert ids["live_missing_social_meta"] == "WARN"
    assert ids["live_mcp_discovered"] == "PASS"


def test_cards_and_dual_mode_parser() -> None:
    form = audit_input_form()
    assert form["submit_cta"]["selection"]["action"] == "run_audit"

    # Both direct JSON and ASI:One natural-language prose should resolve cleanly
    parsed_json = parse_user_input('{"action": "inspect_finding", "finding_id": "repo_missing_ci"}')
    assert parsed_json == {"kind": "selection", "data": {"action": "inspect_finding", "finding_id": "repo_missing_ci"}}

    parsed_nl = parse_user_input("The user picked finding live_missing_security_headers with nginx_headers")
    assert parsed_nl["kind"] == "selection"
    assert parsed_nl["data"]["finding_id"] == "live_missing_security_headers"
    assert parsed_nl["data"]["patch_format"] == "nginx_headers"

    parsed_prompt = parse_user_input("Audit https://github.com/fastapi/fastapi and https://fastapi.tiangolo.com for oss")
    assert parsed_prompt["kind"] == "audit_request"
    assert parsed_prompt["target"].normalized_repo() == "fastapi/fastapi"
    assert parsed_prompt["target"].profile == "oss"


def test_report_aggregation_and_card_payloads() -> None:
    from shipgate.models import Finding, WorkerAuditPayload

    repo_res = WorkerAuditPayload(
        audit_id="a1",
        worker="repo",
        status="ok",
        target_label="acme/app",
        elapsed_ms=120,
        findings=[
            Finding(
                id="repo_missing_ci",
                source="repo",
                category="Automation",
                severity="WARN",
                title="No CI",
                summary="No workflows",
                evidence="absent",
                recommendation="Add ci.yml",
                patch_key="ci_yaml",
            )
        ],
    )
    live_res = WorkerAuditPayload(
        audit_id="a1",
        worker="live",
        status="ok",
        target_label="https://app.example.com",
        elapsed_ms=90,
        findings=[
            Finding(
                id="live_missing_security_headers",
                source="live",
                category="HTTP Security Headers",
                severity="WARN",
                title="Missing Headers",
                summary="Missing 5 headers",
                evidence="checked headers",
                recommendation="Add HSTS/CSP",
                patch_key="nginx_headers",
            )
        ],
    )
    report = aggregate_report("a1", AuditTarget(repo="acme/app", live_url="https://app.example.com"), repo_res, live_res, 210)
    assert report.score == 84
    assert report.verdict == "FIX_RECOMMENDED"

    c_msg = card_message("Summary", "carousel", findings_carousel(report))
    assert len(c_msg.content[1].metadata["card_payload"]) < 64_000
    d_card = finding_detail(report, report.findings[0])
    assert d_card["sub_options"]["name"] == "patch_format"
    r_card = bundle_review(report, report.findings[0].id, "nginx_headers")
    assert r_card["approve_cta"]["selection"]["action"] == "confirm_bundle"
    bundle = render_launch_bundle(report, focus_finding_id="live_missing_security_headers", fmt="nginx_headers")
    assert "Strict-Transport-Security" in bundle
    assert "```nginx" in bundle

    # Regression: seo_meta snippet and evidence must avoid raw HTML tags stripped by ASI:One
    seo_finding = Finding(
        id="live_missing_social_meta",
        source="live",
        category="Launch SEO & Sharing",
        severity="WARN",
        title="Incomplete Social Share / OpenGraph Metadata",
        summary="Missing og:title",
        evidence="Parsed HTML head of https://app.example.com; missing: og:title",
        recommendation="Add OpenGraph metadata",
        patch_key="seo_meta",
    )
    seo_report = aggregate_report("a2", AuditTarget(live_url="https://app.example.com"), None, WorkerAuditPayload("a2", "live", "ok", "https://app.example.com", 50, [seo_finding]), 50)
    seo_bundle = render_launch_bundle(seo_report, focus_finding_id="live_missing_social_meta", fmt="auto")
    assert "export const metadata" in seo_bundle
    assert "<meta" not in seo_bundle and "<head>" not in seo_bundle
