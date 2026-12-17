"""ASI:One Interactive Card builders and dual-mode (JSON + NL prose) parser."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from uagents_core.contrib.protocols.chat import ChatMessage, MetadataContent, TextContent

from .models import AuditReport, AuditTarget, Finding, TargetProfile


def card_message(
    narration: str,
    card_kind: str,
    card_payload: dict[str, Any],
    *,
    is_terminal: bool = False,
    drawer_width_px: int = 580,
) -> ChatMessage:
    """Build an ACP ChatMessage containing narration + ASI:One Interactive Card metadata."""
    metadata: dict[str, str] = {
        "card_protocol_version": "1",
        "requires_card_interaction": "true",
        "card_kind": card_kind,
        "card_payload": json.dumps(card_payload),
        "preferred_drawer_width_px": str(max(320, min(800, drawer_width_px))),
    }
    if is_terminal:
        metadata["is_terminal"] = "true"
    return ChatMessage(
        timestamp=datetime.now(timezone.utc),
        msg_id=uuid4(),
        content=[
            TextContent(type="text", text=narration),
            MetadataContent(type="metadata", metadata=metadata),
        ],
    )


def text_message(text: str) -> ChatMessage:
    """Build a plain ACP ChatMessage."""
    return ChatMessage(
        timestamp=datetime.now(timezone.utc),
        msg_id=uuid4(),
        content=[TextContent(type="text", text=text)],
    )


def audit_input_form() -> dict[str, Any]:
    """Form card allowing builders to submit a GitHub repo and/or live URL inside ASI:One."""
    return {
        "title": "ShipGate Pre-Launch Audit",
        "fields": [
            {
                "name": "repo",
                "kind": "text",
                "label": "GitHub Repo (owner/repo or URL)",
                "required": False,
            },
            {
                "name": "live_url",
                "kind": "text",
                "label": "Live App URL (https://...)",
                "required": False,
            },
            {
                "name": "profile",
                "kind": "select",
                "label": "Launch Profile",
                "options": [
                    {"value": "hackathon", "label": "Hackathon / Demo Launch"},
                    {"value": "saas", "label": "Public SaaS / Web App"},
                    {"value": "oss", "label": "Open-Source Release"},
                    {"value": "mcp", "label": "AI Agent / MCP Endpoint"},
                ],
            },
        ],
        "submit_cta": {
            "label": "Run 3-Agent Audit",
            "selection": {"action": "run_audit"},
        },
    }


def _badge_for_severity(severity: str) -> list[dict[str, str]]:
    if severity == "CRITICAL":
        return [{"label": "CRITICAL", "variant": "warning"}]
    if severity == "WARN":
        return [{"label": "WARN", "variant": "info"}]
    return [{"label": "PASS", "variant": "success"}]


def findings_carousel(report: AuditReport) -> dict[str, Any]:
    """Carousel card summarizing prioritized findings across Repo & Live Probe agents."""
    counts = report.counts()
    items = []
    for f in report.findings[:10]:
        items.append(
            {
                "id": f.id,
                "title": f"[{f.severity}] {f.title[:48]}",
                "subtitle": f"{f.source.upper()} · {f.category} · {f.summary[:72]}",
                "badges": _badge_for_severity(f.severity),
                "secondary_text": "Inspect & Fix" if f.severity != "PASS" else "Verified",
                "primary_cta": {
                    "label": "Inspect",
                    "selection": {"action": "inspect_finding", "finding_id": f.id},
                },
            }
        )
    return {
        "title": f"ShipGate Score: {report.score}/100 ({report.verdict})",
        "subtitle": f"{counts['CRITICAL']} Critical · {counts['WARN']} Warn · {counts['PASS']} Pass ({report.elapsed_ms} ms)",
        "items": items,
    }


def finding_detail(report: AuditReport, finding: Finding) -> dict[str, Any]:
    """Detail card showing live evidence and remediation export options."""
    return {
        "title": f"[{finding.severity}] {finding.title}",
        "summary_rows": [
            {"label": "Finding ID", "value": finding.id},
            {"label": "Agent", "value": f"shipgate_{finding.source}_probe" if finding.source == "live" else "shipgate_repo_inspector"},
            {"label": "Category", "value": finding.category},
            {"label": "Evidence", "value": finding.evidence[:180]},
            {"label": "Fix", "value": finding.recommendation[:180]},
        ],
        "sub_options": {
            "name": "patch_format",
            "kind": "radio",
            "label": "Remediation Format",
            "choices": [
                {"value": "auto", "label": "Recommended Auto-Fix", "secondary_text": "Tailored config"},
                {"value": "nginx_headers", "label": "Nginx Security Headers", "secondary_text": "TLS/CSP/HSTS"},
                {"value": "nextjs_headers", "label": "Next.js Headers Config", "secondary_text": "next.config.mjs"},
                {"value": "security_md", "label": "SECURITY.md Policy", "secondary_text": "Disclosure template"},
            ],
        },
        "ctas": [
            {
                "label": "Prepare Fix Bundle",
                "primary": True,
                "selection": {"action": "prepare_bundle", "finding_id": finding.id},
            },
            {
                "label": "Back to Findings",
                "selection": {"action": "back_to_carousel"},
            },
        ],
    }


def bundle_review(report: AuditReport, finding_id: str, patch_format: str) -> dict[str, Any]:
    """Review card confirming full launch report export and optional 24/7 watch quote."""
    counts = report.counts()
    repo_label = report.target.normalized_repo() or "N/A"
    url_label = report.target.normalized_url() or "N/A"
    return {
        "title": "Confirm Launch Fix Bundle",
        "summary_rows": [
            {"label": "Readiness Score", "value": f"{report.score}/100 ({report.verdict})"},
            {"label": "GitHub Repo", "value": repo_label},
            {"label": "Live URL", "value": url_label},
            {"label": "Focus Finding", "value": f"{finding_id} ({patch_format})"},
            {"label": "Issues Found", "value": f"{counts['CRITICAL']} Critical / {counts['WARN']} Warn"},
            {"label": "Optional Watch", "value": "0.01 USDC/month via Fetch Payment Protocol"},
        ],
        "approve_cta": {
            "label": "Generate Full Report & Patches",
            "primary": True,
            "selection": {
                "action": "confirm_bundle",
                "finding_id": finding_id,
                "patch_format": patch_format,
            },
        },
        "reject_cta": {
            "label": "Back to Findings",
            "selection": {"action": "back_to_carousel"},
        },
    }


def parse_user_input(raw_text: str) -> dict[str, Any]:
    """Parse either ASI:One direct-mention JSON selections or natural-language prompts."""
    stripped = raw_text.strip()
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
            if isinstance(data, dict):
                return {"kind": "selection", "data": data}
        except json.JSONDecodeError:
            pass

    lower = stripped.lower()
    if "confirm_bundle" in lower or "generate full report" in lower:
        fmt_match = re.search(r"\b(auto|nginx_headers|nextjs_headers|security_md)\b", lower)
        fid_match = re.search(r"\b((?:repo|live)_[a-z0-9_]+)\b", lower)
        return {
            "kind": "selection",
            "data": {
                "action": "confirm_bundle",
                "finding_id": fid_match.group(1) if fid_match else "",
                "patch_format": fmt_match.group(1) if fmt_match else "auto",
            },
        }
    if "back_to_carousel" in lower or "back to findings" in lower:
        return {"kind": "selection", "data": {"action": "back_to_carousel"}}

    fid_match = re.search(r"\b((?:repo|live)_[a-z0-9_]+)\b", lower)
    if fid_match and ("prepare_bundle" in lower or "nginx_headers" in lower or "nextjs_headers" in lower or "security_md" in lower or "auto" in lower):
        fmt_match = re.search(r"\b(auto|nginx_headers|nextjs_headers|security_md)\b", lower)
        if "prepare" in lower or fmt_match:
            return {
                "kind": "selection",
                "data": {
                    "action": "prepare_bundle",
                    "finding_id": fid_match.group(1),
                    "patch_format": fmt_match.group(1) if fmt_match else "auto",
                },
            }
    if fid_match:
        return {
            "kind": "selection",
            "data": {"action": "inspect_finding", "finding_id": fid_match.group(1)},
        }

    # Natural-language target extraction (GitHub repo + URL + profile)
    gh_match = re.search(r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", stripped)
    repo: str | None = gh_match.group(1).rstrip(".,)") if gh_match else None
    if not repo:
        slug_match = re.search(r"\b([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\b", stripped)
        if slug_match and "." not in slug_match.group(1).split("/")[0] and not slug_match.group(1).startswith(("http", "v1/")):
            repo = slug_match.group(1)

    urls = re.findall(r"https?://[^\s,)\"'>]+", stripped)
    live_url = next((u.rstrip(".,)") for u in urls if "github.com/" not in u.lower()), None)

    profile: TargetProfile = "hackathon"
    for p in ("mcp", "saas", "oss", "hackathon"):
        if re.search(rf"\b{p}\b", lower):
            profile = p  # type: ignore[assignment]
            break

    if repo or live_url:
        return {
            "kind": "audit_request",
            "target": AuditTarget(repo=repo, live_url=live_url, profile=profile),
        }

    if any(k in lower for k in ("watch", "monitor", "pay", "subscribe", "quote")):
        return {"kind": "payment_quote"}

    return {"kind": "show_form"}
