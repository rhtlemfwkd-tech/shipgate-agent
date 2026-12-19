"""Live GitHub repository hygiene and OSV.dev CVE vulnerability auditor."""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any

import httpx

from .models import AuditTarget, Finding, WorkerAuditPayload

GITHUB_API = "https://api.github.com"
OSV_BATCH_API = "https://api.osv.dev/v1/querybatch"

SENSITIVE_FILENAMES = {
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_ed25519",
    "credentials.json",
    "serviceAccountKey.json",
}

PACKAGE_ECOSYSTEMS = (
    ("requirements.txt", "PyPI"),
    ("pyproject.toml", "PyPI"),
    ("package.json", "npm"),
)


def _github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ShipGate-Auditor/0.1",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def parse_requirements_txt(content: str) -> list[tuple[str, str | None]]:
    """Extract (package, exact_pinned_version_or_none) tuples from requirements.txt."""
    deps: list[tuple[str, str | None]] = []
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://")):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9_.\-+]+)?", line)
        if m:
            op, ver = m.group(2), m.group(3)
            exact = ver if (op == "==" and ver) else None
            deps.append((m.group(1), exact))
    return deps[:25]


def parse_pyproject_toml(content: str) -> list[tuple[str, str | None]]:
    """Extract (package, exact_pinned_version_or_none) from pyproject.toml dependencies."""
    deps: list[tuple[str, str | None]] = []
    in_deps = False
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if re.match(r"^dependencies\s*=\s*\[", line):
            in_deps = True
            if "]" in line:
                in_deps = False
            candidates = re.findall(r'"([^"]+)"|\'([^\']+)\'', line)
        elif in_deps:
            if "]" in line:
                in_deps = False
            candidates = re.findall(r'"([^"]+)"|\'([^\']+)\'', line)
        else:
            continue
        for pair in candidates:
            spec = pair[0] or pair[1]
            m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9_.\-+]+)?", spec.strip())
            if m:
                op, ver = m.group(2), m.group(3)
                exact = ver if (op == "==" and ver) else None
                deps.append((m.group(1), exact))
    return deps[:25]


def parse_package_json(content: str) -> list[tuple[str, str | None]]:
    """Extract (package, exact_pinned_version_or_none) from package.json."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    deps: list[tuple[str, str | None]] = []
    for section in ("dependencies", "devDependencies"):
        block = data.get(section)
        if isinstance(block, dict):
            for name, ver in block.items():
                raw_ver = str(ver).strip()
                exact = raw_ver if re.match(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.]+)?$", raw_ver) else None
                deps.append((str(name), exact))
    return deps[:25]


async def _fetch_raw_file(
    client: httpx.AsyncClient,
    repo: str,
    branch: str,
    path: str,
) -> str | None:
    url = f"https://raw.githubusercontent.com/{repo}/{branch}/{path}"
    resp = await client.get(url)
    if resp.status_code == 200 and len(resp.text) < 512_000:
        return resp.text
    return None


async def _query_osv_batch(
    client: httpx.AsyncClient,
    queries: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if not queries:
        return []
    resp = await client.post(OSV_BATCH_API, json={"queries": queries})
    if resp.status_code != 200:
        return []
    return resp.json().get("results", [])


async def inspect_github_repo(
    audit_id: str,
    target: AuditTarget,
    client: httpx.AsyncClient | None = None,
) -> WorkerAuditPayload:
    """Inspect a public GitHub repository for hygiene, secret exposure, and OSV CVEs."""
    t0 = time.monotonic()
    repo = target.normalized_repo()
    if not repo:
        return WorkerAuditPayload(
            audit_id=audit_id,
            worker="repo",
            status="skipped",
            target_label="none",
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            findings=[],
        )

    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(timeout=12.0, follow_redirects=True, headers=_github_headers())

    findings: list[Finding] = []
    meta: dict[str, Any] = {"repo": repo}
    try:
        repo_resp = await client.get(f"{GITHUB_API}/repos/{repo}")
        if repo_resp.status_code == 404:
            return WorkerAuditPayload(
                audit_id=audit_id,
                worker="repo",
                status="error",
                target_label=repo,
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                error=f"Repository '{repo}' not found or is private (HTTP 404).",
                findings=[
                    Finding(
                        id="repo_not_accessible",
                        source="repo",
                        category="Repository Access",
                        severity="CRITICAL",
                        title="Repository Not Publicly Accessible",
                        summary=f"GitHub returned HTTP 404 for {repo}. Judges and outside users cannot inspect private repos.",
                        evidence=f"GET {GITHUB_API}/repos/{repo} -> 404",
                        recommendation="Verify the repository slug and switch repository visibility to Public before submission.",
                        patch_key="checklist",
                    )
                ],
            )
        if repo_resp.status_code != 200:
            return WorkerAuditPayload(
                audit_id=audit_id,
                worker="repo",
                status="error",
                target_label=repo,
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                error=f"GitHub API returned HTTP {repo_resp.status_code}.",
            )

        info = repo_resp.json()
        branch = info.get("default_branch") or "main"
        meta.update(
            {
                "default_branch": branch,
                "stars": info.get("stargazers_count", 0),
                "open_issues": info.get("open_issues_count", 0),
                "license": (info.get("license") or {}).get("spdx_id"),
                "description": info.get("description") or "",
                "pushed_at": info.get("pushed_at"),
            }
        )

        contents_resp = await client.get(f"{GITHUB_API}/repos/{repo}/contents?ref={branch}")
        entries = contents_resp.json() if contents_resp.status_code == 200 and isinstance(contents_resp.json(), list) else []
        root_names = {e.get("name", ""): e.get("type", "") for e in entries}
        root_lower = {name.lower(): name for name in root_names}

        # 1. Sensitive / secret file exposure check
        exposed = sorted(n for n in root_names if n in SENSITIVE_FILENAMES or n.endswith((".pem", ".key", ".p12")))
        if exposed:
            findings.append(
                Finding(
                    id="repo_sensitive_files",
                    source="repo",
                    category="Secrets & Hygiene",
                    severity="CRITICAL",
                    title="Potential Secret Files Committed in Repo Root",
                    summary=f"Found {len(exposed)} sensitive filename(s) at repository root: {', '.join(exposed)}.",
                    evidence=f"Root directory entries on branch '{branch}': {', '.join(exposed)}",
                    recommendation="Remove secret files from Git tracking (`git rm --cached`), rotate exposed keys, and add entries to `.gitignore`.",
                    patch_key="gitignore",
                )
            )
        else:
            findings.append(
                Finding(
                    id="repo_secrets_clean",
                    source="repo",
                    category="Secrets & Hygiene",
                    severity="PASS",
                    title="No Sensitive Secret Files in Repo Root",
                    summary="Checked root tree for `.env`, private keys, and credential files; none found.",
                    evidence=f"Inspected {len(root_names)} root entries on '{branch}'.",
                    recommendation="Keep `.env*` and key extensions ignored in `.gitignore`.",
                    patch_key="checklist",
                )
            )

        # 2. README quality check
        readme_key = next((root_lower[k] for k in ("readme.md", "readme.rst", "readme.txt", "readme") if k in root_lower), None)
        if not readme_key:
            findings.append(
                Finding(
                    id="repo_missing_readme",
                    source="repo",
                    category="Documentation",
                    severity="CRITICAL",
                    title="Missing README.md",
                    summary="Repository root has no README file, blocking quickstart and onboarding.",
                    evidence=f"No README found among root files on '{branch}'.",
                    recommendation="Add a README.md with setup instructions, architecture overview, and usage examples.",
                    patch_key="readme",
                )
            )
        else:
            readme_text = await _fetch_raw_file(client, repo, branch, readme_key) or ""
            has_install = bool(re.search(r"(install|setup|quickstart|pip |npm |uv |docker)", readme_text, re.I))
            if len(readme_text) < 250 or not has_install:
                findings.append(
                    Finding(
                        id="repo_thin_readme",
                        source="repo",
                        category="Documentation",
                        severity="WARN",
                        title="README Lacks Setup or Quickstart Instructions",
                        summary=f"{readme_key} is {len(readme_text)} chars and appears to lack clear installation/run commands.",
                        evidence=f"{readme_key}: {len(readme_text)} chars, setup_keywords={has_install}",
                        recommendation="Add a Quickstart section with exact install, environment variable, and test commands.",
                        patch_key="readme",
                    )
                )
            else:
                findings.append(
                    Finding(
                        id="repo_readme_ok",
                        source="repo",
                        category="Documentation",
                        severity="PASS",
                        title="README Present with Setup Instructions",
                        summary=f"{readme_key} ({len(readme_text)} chars) includes setup/run guidance.",
                        evidence=f"{readme_key}: {len(readme_text)} chars",
                        recommendation="Keep Quickstart commands verified on clean environments.",
                        patch_key="checklist",
                    )
                )

        # 3. License & SECURITY.md
        license_spdx = meta["license"]
        has_license_file = any(k in root_lower for k in ("license", "license.md", "license.txt"))
        if not license_spdx or license_spdx == "NOASSERTION":
            if has_license_file:
                # GitHub could not recognize the LICENSE file's SPDX id: an
                # unrecognized license is a WARN, never a green PASS (v3 fix).
                findings.append(
                    Finding(
                        id="repo_license_unrecognized",
                        source="repo",
                        category="Legal & Trust",
                        severity="WARN",
                        title="License File Present but SPDX Unrecognized (NOASSERTION)",
                        summary="A LICENSE file exists, but GitHub could not map it to a recognized SPDX license, so reuse rights are unclear.",
                        evidence=f"GitHub SPDX license={license_spdx!r} despite LICENSE file in repo root.",
                        recommendation="Replace the LICENSE file with a standard MIT or Apache-2.0 text so its SPDX id is recognized.",
                        patch_key="license",
                    )
                )
            else:
                findings.append(
                    Finding(
                        id="repo_missing_license",
                        source="repo",
                        category="Legal & Trust",
                        severity="WARN",
                        title="Missing Open-Source LICENSE",
                        summary="No SPDX license detected; outside builders and enterprise evaluators hesitate to adopt unlicensed code.",
                        evidence="GitHub license=None and no LICENSE file in repo root.",
                        recommendation="Add an MIT or Apache-2.0 LICENSE file to clarify reuse rights.",
                        patch_key="license",
                    )
                )
        else:
            findings.append(
                Finding(
                    id="repo_license_ok",
                    source="repo",
                    category="Legal & Trust",
                    severity="PASS",
                    title=f"License Declared ({meta['license'] or 'File Present'})",
                    summary="Clear open-source license metadata is present.",
                    evidence=f"SPDX license={meta['license']}",
                    recommendation="Ensure third-party notices remain accurate.",
                    patch_key="checklist",
                )
            )

        if "security.md" not in root_lower:
            findings.append(
                Finding(
                    id="repo_missing_security_policy",
                    source="repo",
                    category="Security Policy",
                    severity="WARN",
                    title="Missing SECURITY.md Disclosure Policy",
                    summary="No SECURITY.md found for responsible vulnerability reporting.",
                    evidence="Checked root entries for SECURITY.md -> absent.",
                    recommendation="Add SECURITY.md specifying supported versions and reporting email/channel.",
                    patch_key="security_md",
                )
            )

        # 4. Dependency & CVE check via OSV.dev
        osv_queries: list[dict[str, Any]] = []
        osv_labels: list[str] = []
        manifests_seen: list[str] = []
        for manifest_name, ecosystem in PACKAGE_ECOSYSTEMS:
            if manifest_name not in root_names:
                continue
            raw_manifest = await _fetch_raw_file(client, repo, branch, manifest_name)
            if not raw_manifest:
                continue
            manifests_seen.append(manifest_name)
            if manifest_name == "requirements.txt":
                parsed = parse_requirements_txt(raw_manifest)
            elif manifest_name == "pyproject.toml":
                parsed = parse_pyproject_toml(raw_manifest)
            else:
                parsed = parse_package_json(raw_manifest)
            for pkg, ver in parsed:
                if ver:
                    osv_queries.append({"package": {"name": pkg, "ecosystem": ecosystem}, "version": ver})
                    osv_labels.append(f"{ecosystem}:{pkg}=={ver}")

        meta["pinned_deps_checked"] = len(osv_queries)
        if osv_queries:
            osv_results = await _query_osv_batch(client, osv_queries[:30])
            if not osv_results:
                # A failed/empty OSV response is inconclusive, never a clean PASS (v3 fix).
                findings.append(
                    Finding(
                        id="repo_osv_query_failed",
                        source="repo",
                        category="Supply Chain (OSV.dev)",
                        severity="WARN",
                        title="OSV.dev Query Failed or Returned No Results",
                        summary=f"OSV.dev returned no results for {len(osv_queries)} pinned dependencies, so CVE status is unverified.",
                        evidence=f"POST {OSV_BATCH_API} returned empty/invalid response.",
                        recommendation="Re-run the audit when OSV.dev is reachable; do not treat an empty response as a clean scan.",
                        patch_key="checklist",
                    )
                )
            else:
                vuln_hits: list[str] = []
                for label, res in zip(osv_labels, osv_results):
                    vulns = res.get("vulns") or []
                    if vulns:
                        ids = [v.get("id", "CVE") for v in vulns[:2]]
                        vuln_hits.append(f"{label} ({', '.join(ids)})")
                meta["osv_vuln_count"] = len(vuln_hits)
                if vuln_hits:
                    findings.append(
                        Finding(
                            id="repo_osv_vulnerabilities",
                            source="repo",
                            category="Supply Chain (OSV.dev)",
                            severity="CRITICAL",
                            title=f"Known CVEs in {len(vuln_hits)} Pinned Dependencies",
                            summary=f"OSV.dev flagged vulnerable pinned dependencies: {'; '.join(vuln_hits[:4])}.",
                            evidence=f"Queried {len(osv_queries)} pinned dependencies via {OSV_BATCH_API}: {', '.join(vuln_hits[:6])}",
                            recommendation="Upgrade affected dependencies to patched versions and re-run tests before release.",
                            patch_key="checklist",
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            id="repo_osv_clean",
                            source="repo",
                            category="Supply Chain (OSV.dev)",
                            severity="PASS",
                            title=f"0 Known CVEs Across {len(osv_queries)} Pinned Dependencies",
                            summary="Live OSV.dev batch query returned zero known vulnerabilities for inspected manifests.",
                            evidence=f"Queried {len(osv_queries)} packages against {OSV_BATCH_API}.",
                            recommendation="Keep Dependabot or CI dependency audits enabled.",
                            patch_key="checklist",
                        )
                    )
        elif manifests_seen:
            # Manifests exist but nothing is exactly pinned: OSV cannot be
            # checked, so emit an explicit WARN row instead of silence (v3 fix).
            findings.append(
                Finding(
                    id="repo_osv_no_pinned_deps",
                    source="repo",
                    category="Supply Chain (OSV.dev)",
                    severity="WARN",
                    title="No Exact-Pinned Dependencies to OSV-Check",
                    summary=f"Manifest(s) {", ".join(manifests_seen)} found, but no dependencies use exact (==) pins, so OSV.dev CVE status is unverified.",
                    evidence=f"Parsed {", ".join(manifests_seen)}: 0 pinned dependencies.",
                    recommendation="Pin release dependencies with exact versions (==) so OSV.dev can check them, or run the audit with a lockfile.",
                    patch_key="checklist",
                )
            )

        # 5. CI Workflow presence
        has_github_dir = ".github" in root_names
        if has_github_dir:
            wf_resp = await client.get(f"{GITHUB_API}/repos/{repo}/contents/.github/workflows?ref={branch}")
            has_ci = wf_resp.status_code == 200 and isinstance(wf_resp.json(), list) and len(wf_resp.json()) > 0
        else:
            has_ci = False
        if not has_ci:
            findings.append(
                Finding(
                    id="repo_missing_ci",
                    source="repo",
                    category="Automation & CI",
                    severity="WARN",
                    title="No GitHub Actions CI Workflow Detected",
                    summary="No workflows found under `.github/workflows`, so PRs and releases lack automated test gates.",
                    evidence=f"GET {GITHUB_API}/repos/{repo}/contents/.github/workflows -> absent/empty",
                    recommendation="Add a lightweight CI workflow running lint and unit tests on push/PR.",
                    patch_key="ci_yaml",
                )
            )
        else:
            findings.append(
                Finding(
                    id="repo_ci_present",
                    source="repo",
                    category="Automation & CI",
                    severity="PASS",
                    title="Automated CI Workflow Configured",
                    summary="Repository includes `.github/workflows` automation.",
                    evidence="Verified `.github/workflows` contains workflow definition(s).",
                    recommendation="Ensure required status checks guard the default branch.",
                    patch_key="checklist",
                )
            )

        return WorkerAuditPayload(
            audit_id=audit_id,
            worker="repo",
            status="ok",
            target_label=repo,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            findings=findings,
            metadata=meta,
        )
    except Exception as exc:  # pragma: no cover - defensive runtime fallback
        return WorkerAuditPayload(
            audit_id=audit_id,
            worker="repo",
            status="error",
            target_label=repo,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            error=str(exc),
        )
    finally:
        if owns_client:
            await client.aclose()
