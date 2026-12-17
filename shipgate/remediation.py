"""Audit scoring and concrete remediation artifact generator."""

from __future__ import annotations

from .models import AuditReport, AuditTarget, Finding, WorkerAuditPayload


def aggregate_report(
    audit_id: str,
    target: AuditTarget,
    repo_res: WorkerAuditPayload | None,
    live_res: WorkerAuditPayload | None,
    elapsed_ms: int,
) -> AuditReport:
    """Combine worker payloads into a scored AuditReport sorted by severity."""
    findings: list[Finding] = []
    if repo_res:
        findings.extend(repo_res.findings)
    if live_res:
        findings.extend(live_res.findings)

    severity_rank = {"CRITICAL": 0, "WARN": 1, "PASS": 2}
    findings.sort(key=lambda f: (severity_rank.get(f.severity, 9), f.source, f.id))

    score = 100
    critical_count = 0
    for f in findings:
        if f.severity == "CRITICAL":
            score -= 25
            critical_count += 1
        elif f.severity == "WARN":
            score -= 8
    score = max(0, min(100, score))

    if critical_count > 0 or score < 60:
        verdict = "BLOCKED"
    elif score < 88:
        verdict = "FIX_RECOMMENDED"
    else:
        verdict = "READY"

    return AuditReport(
        audit_id=audit_id,
        target=target,
        score=score,
        verdict=verdict,
        findings=findings,
        repo_metadata=repo_res.metadata if repo_res else {},
        live_metadata=live_res.metadata if live_res else {},
        elapsed_ms=elapsed_ms,
    )


def render_patch_snippet(report: AuditReport, finding: Finding, fmt: str = "auto") -> str:
    """Produce a copy-pasteable remediation snippet for a finding and chosen output format."""
    key = finding.patch_key if fmt == "auto" else fmt
    repo_name = report.target.normalized_repo() or "owner/repo"
    live_url = report.target.normalized_url() or "https://your-app.example.com"

    if key == "nginx_headers":
        return (
            "# Add inside your nginx server {} block\n"
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
            'add_header Content-Security-Policy "default-src \'self\'; img-src \'self\' https: data:;" always;\n'
            'add_header X-Content-Type-Options "nosniff" always;\n'
            'add_header X-Frame-Options "DENY" always;\n'
            'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n'
        )
    if key == "nextjs_headers":
        return (
            "// next.config.mjs — headers()\n"
            "const securityHeaders = [\n"
            "  { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },\n"
            "  { key: 'X-Content-Type-Options', value: 'nosniff' },\n"
            "  { key: 'X-Frame-Options', value: 'DENY' },\n"
            "  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },\n"
            "];\n"
        )
    if key == "security_md":
        return (
            f"# Security Policy ({repo_name})\n\n"
            "## Reporting a Vulnerability\n"
            "Please report security issues privately via GitHub Security Advisories "
            "or email the maintainer before public disclosure. Expect an initial response within 48 hours.\n"
        )
    if key == "gitignore":
        return (
            "# Secrets & local env\n"
            ".env\n.env.*\n*.pem\n*.key\n*.p12\ncredentials.json\n"
        )
    if key == "ci_yaml":
        return (
            "# .github/workflows/ci.yml\n"
            "name: CI\n"
            "on: [push, pull_request]\n"
            "jobs:\n"
            "  test:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - uses: actions/setup-python@v5\n"
            "        with: { python-version: '3.12' }\n"
            "      - run: pip install -r requirements.txt && pytest\n"
        )
    if key == "seo_meta":
        return (
            "// Framework metadata config (safe for Next.js App Router) + required OpenGraph fields\n"
            "export const metadata = {\n"
            '  title: "Your App Name",\n'
            f'  description: "Launch-ready web app at {live_url}",\n'
            "  openGraph: {\n"
            '    title: "Your App Name",\n'
            f'    url: "{live_url}",\n'
            f'    images: ["{live_url.rstrip("/")}/og.png"],\n'
            "  },\n"
            "};\n"
            "// Plain HTML equivalents: title, meta[name=description], meta[property=og:title], meta[property=og:image]\n"
        )
    if key == "readme":
        return (
            f"# {repo_name}\n\n"
            "## Quickstart\n"
            "```bash\n"
            f"git clone https://github.com/{repo_name}.git\n"
            "cd " + repo_name.split("/")[-1] + "\n"
            "# install & run\n"
            "```\n"
        )
    if key == "license":
        return "Add an MIT or Apache-2.0 LICENSE file via GitHub: Add file -> Create new file -> LICENSE.\n"

    return (
        f"## Action Item: {finding.title}\n"
        f"- Target: {repo_name} | {live_url}\n"
        f"- Evidence: {finding.evidence}\n"
        f"- Fix: {finding.recommendation}\n"
    )


def _code_fence_lang(patch_key: str) -> str:
    return {
        "nginx_headers": "nginx",
        "nextjs_headers": "js",
        "security_md": "markdown",
        "gitignore": "text",
        "ci_yaml": "yaml",
        "seo_meta": "ts",
        "readme": "markdown",
    }.get(patch_key, "text")


def render_launch_bundle(report: AuditReport, focus_finding_id: str | None = None, fmt: str = "auto") -> str:
    """Render a full Markdown launch readiness report + remediation bundle."""
    counts = report.counts()
    repo_label = report.target.normalized_repo() or "Not provided"
    url_label = report.target.normalized_url() or "Not provided"
    lines = [
        f"# ShipGate Launch Readiness Report (`{report.verdict}` — {report.score}/100)",
        "",
        f"- **Audit ID**: `{report.audit_id}` ({report.elapsed_ms} ms, 3-Agent ACP Squad)",
        f"- **GitHub Repo**: `{repo_label}`",
        f"- **Live URL**: `{url_label}`",
        f"- **Summary**: {counts['CRITICAL']} Critical · {counts['WARN']} Warnings · {counts['PASS']} Passed",
        "",
        "## Prioritized Findings",
        "",
    ]
    for f in report.findings:
        lines.append(f"- **[{f.severity}] {f.title}** (`{f.category}`) — {f.summary} _(Evidence: {f.evidence})_")

    actionable = [f for f in report.findings if f.severity != "PASS"]
    if focus_finding_id:
        chosen = next((f for f in report.findings if f.id == focus_finding_id), None)
        if chosen:
            actionable = [chosen] + [f for f in actionable if f.id != chosen.id]

    if actionable:
        lines.append("")
        lines.append("## Copy-Paste Remediation Snippets")
        for f in actionable[:3]:
            use_fmt = fmt if (focus_finding_id and f.id == focus_finding_id) else "auto"
            key = f.patch_key if use_fmt == "auto" else use_fmt
            lang = _code_fence_lang(key)
            lines.append("")
            lines.append(f"### {f.title}")
            lines.append("")
            lines.append(f"```{lang}")
            lines.append(render_patch_snippet(report, f, fmt=use_fmt).rstrip())
            lines.append("```")
    return "\n".join(lines)
