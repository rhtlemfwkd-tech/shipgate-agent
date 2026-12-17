"""Three-agent ACP squad for ShipGate: Coordinator, Repo Inspector, and Live Probe."""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from uagents import Agent, Context, Protocol
from uagents.crypto import Identity
from uagents.mailbox import AgentverseConnectRequest, register_in_agentverse
from uagents.resolver import Resolver, RulesBasedResolver
from uagents_core.registration import RegistrationRequest
from uagents_core.contrib.protocols.chat import (
    ChatAcknowledgement,
    ChatMessage,
    EndSessionContent,
    StartSessionContent,
    TextContent,
    chat_protocol_spec,
)
from uagents_core.contrib.protocols.payment import (
    CommitPayment,
    CompletePayment,
    Funds,
    RejectPayment,
    RequestPayment,
    payment_protocol_spec,
)

from .cards import (
    audit_input_form,
    bundle_review,
    card_message,
    finding_detail,
    findings_carousel,
    parse_user_input,
    text_message,
)
from .live_probe import probe_live_endpoint
from .models import AuditReport, AuditTarget, WorkerAuditPayload
from .remediation import aggregate_report, render_launch_bundle
from .repo_auditor import inspect_github_repo


@dataclass
class PendingAudit:
    """Tracks asynchronous ACP replies from repo and live worker agents."""

    expected: set[str]
    results: dict[str, WorkerAuditPayload] = field(default_factory=dict)
    done: asyncio.Event = field(default_factory=asyncio.Event)


def _extract_text_blocks(msg: ChatMessage) -> tuple[bool, bool, str]:
    has_start = False
    has_end = False
    texts: list[str] = []
    for item in msg.content:
        if isinstance(item, StartSessionContent):
            has_start = True
        elif isinstance(item, EndSessionContent):
            has_end = True
        elif isinstance(item, TextContent):
            texts.append(item.text)
    return has_start, has_end, "\n".join(texts).strip()


def _attach_agentverse_autoregister(agent: Agent) -> None:
    """Register a mailbox agent in Agentverse at startup when AGENTVERSE_API_KEY is set."""

    @agent.on_event("startup")
    async def _register_on_startup(ctx: Context) -> None:
        api_key = os.environ.get("AGENTVERSE_API_KEY", "").strip()
        if not api_key or not agent._use_mailbox:
            return
        req = AgentverseConnectRequest(
            user_token=api_key,
            agent_type="mailbox",
            endpoint=agent._agentverse.mailbox_endpoint,
        )
        reg = RegistrationRequest(
            address=agent.address,
            name=agent.name,
            handle=agent._handle,
            url=agent._agentverse.mailbox_endpoint,
            agent_type="mailbox",
            profile=agent._build_registration_profile(),
            endpoints=agent._endpoints,
            protocols=list(agent.protocols.keys()),
            metadata=agent.metadata,
        )
        res = await register_in_agentverse(
            request=req,
            identity=agent._identity,
            prefix=agent._prefix,
            agentverse=agent._agentverse,
            agent_details=reg,
        )
        if not res.success and agent._handle:
            ctx.logger.warning(f"Agentverse registration failed with handle={agent._handle!r} ({res.detail}); retrying without handle.")
            reg_no_handle = reg.model_copy(update={"handle": None})
            res = await register_in_agentverse(
                request=req,
                identity=agent._identity,
                prefix=agent._prefix,
                agentverse=agent._agentverse,
                agent_details=reg_no_handle,
            )
        if res.success:
            ctx.logger.info(f"Registered in Agentverse mailbox: {agent.address}")
        else:
            ctx.logger.error(f"Agentverse registration failed for {agent.address}: {res.detail}")


def _make_agent(
    *,
    name: str,
    seed: str,
    port: int,
    use_mailbox: bool,
    resolver: Resolver | None = None,
    readme_path: str | None = None,
    description: str | None = None,
    handle: str | None = None,
    concurrent: bool = False,
) -> Agent:
    if use_mailbox:
        agent = Agent(
            name=name,
            seed=seed,
            port=port,
            mailbox=True,
            publish_agent_details=True,
            readme_path=readme_path,
            description=description,
            handle=handle,
            handle_messages_concurrently=concurrent,
        )
        _attach_agentverse_autoregister(agent)
        return agent
    return Agent(
        name=name,
        seed=seed,
        port=port,
        endpoint=[f"http://127.0.0.1:{port}/submit"],
        resolve=resolver,
        publish_agent_details=False,
        description=description,
        handle_messages_concurrently=concurrent,
    )


def squad_addresses(seed_prefix: str | None = None) -> dict[str, str]:
    """Compute deterministic uAgent addresses for all 3 roles without instantiating Agent objects."""
    prefix = seed_prefix or os.environ.get("SHIPGATE_SEED_PREFIX", "shipgate-merry-shipmas-2026")
    return {
        "coordinator": Identity.from_seed(f"{prefix}-coordinator", 0).address,
        "repo": Identity.from_seed(f"{prefix}-repo-inspector", 0).address,
        "live": Identity.from_seed(f"{prefix}-live-probe", 0).address,
    }


def build_role_agent(
    role: str,
    *,
    use_mailbox: bool = False,
    base_port: int = 8000,
    seed_prefix: str | None = None,
    readme_dir: str | None = None,
    extra_routes: dict[str, str] | None = None,
) -> Agent:
    """Instantiate a single ShipGate ACP role agent without polluting local dispatcher with siblings."""
    prefix = seed_prefix or os.environ.get("SHIPGATE_SEED_PREFIX", "shipgate-merry-shipmas-2026")
    addrs = squad_addresses(prefix)
    resolved_readme_dir = readme_dir or str(Path(__file__).resolve().parents[1])
    candidate_readme = os.path.join(resolved_readme_dir, "README.md")
    coord_readme = candidate_readme if os.path.isfile(candidate_readme) else None

    local_rules: dict[str, str] = {
        addrs["coordinator"]: f"http://127.0.0.1:{base_port}/submit",
        addrs["repo"]: f"http://127.0.0.1:{base_port + 1}/submit",
        addrs["live"]: f"http://127.0.0.1:{base_port + 2}/submit",
    }
    if extra_routes:
        local_rules.update(extra_routes)
    resolver: Resolver | None = None if use_mailbox else RulesBasedResolver(local_rules)

    if role == "repo":
        agent = _make_agent(
            name="shipgate_repo_inspector",
            seed=f"{prefix}-repo-inspector",
            port=base_port + 1,
            use_mailbox=use_mailbox,
            resolver=resolver,
            description="Inspects GitHub repositories for secrets, README, LICENSE, CI, and OSV.dev CVEs via ACP.",
            handle=os.environ.get("SHIPGATE_REPO_HANDLE") or None,
        )
        _wire_repo_worker(agent)
        return agent
    if role == "live":
        agent = _make_agent(
            name="shipgate_live_probe",
            seed=f"{prefix}-live-probe",
            port=base_port + 2,
            use_mailbox=use_mailbox,
            resolver=resolver,
            description="Probes live URLs for TLS expiry, HTTP security headers, OpenGraph metadata, and MCP endpoints via ACP.",
            handle=os.environ.get("SHIPGATE_LIVE_HANDLE") or None,
        )
        _wire_live_worker(agent)
        return agent
    if role == "coordinator":
        coordinator = _make_agent(
            name=os.environ.get("SHIPGATE_COORDINATOR_NAME", "ShipGate"),
            seed=f"{prefix}-coordinator",
            port=base_port,
            use_mailbox=use_mailbox,
            resolver=resolver,
            readme_path=coord_readme,
            description="3-agent launch readiness squad inside ASI:One: audits GitHub repos, OSV.dev CVEs, TLS, headers, and OpenGraph with copy-paste patches.",
            handle=os.environ.get("SHIPGATE_COORDINATOR_HANDLE", "shipgate"),
            concurrent=True,
        )
        _wire_coordinator(coordinator, addrs["repo"], addrs["live"])
        return coordinator
    raise ValueError(f"Unknown ShipGate role: {role}")


def build_squad(
    *,
    use_mailbox: bool = False,
    base_port: int = 8000,
    seed_prefix: str | None = None,
    readme_dir: str | None = None,
    extra_routes: dict[str, str] | None = None,
) -> tuple[Agent, Agent, Agent]:
    """Instantiate all 3 ShipGate ACP agents together (suitable for single-process Bureau/tests)."""
    return (
        build_role_agent("coordinator", use_mailbox=use_mailbox, base_port=base_port, seed_prefix=seed_prefix, readme_dir=readme_dir, extra_routes=extra_routes),
        build_role_agent("repo", use_mailbox=use_mailbox, base_port=base_port, seed_prefix=seed_prefix, readme_dir=readme_dir, extra_routes=extra_routes),
        build_role_agent("live", use_mailbox=use_mailbox, base_port=base_port, seed_prefix=seed_prefix, readme_dir=readme_dir, extra_routes=extra_routes),
    )


def _wire_repo_worker(agent: Agent) -> None:
    proto = Protocol(spec=chat_protocol_spec)

    @proto.on_message(ChatMessage)
    async def handle_repo_task(ctx: Context, sender: str, msg: ChatMessage) -> None:
        await ctx.send(
            sender,
            ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id),
        )
        _, _, text = _extract_text_blocks(msg)
        try:
            envelope = json.loads(text)
            task = envelope.get("shipgate_task")
        except Exception:
            task = None
        if not isinstance(task, dict):
            await ctx.send(
                sender,
                text_message("I am ShipGate Repo Inspector. Send requests through ShipGate Coordinator or pass JSON `shipgate_task`."),
            )
            return

        target = AuditTarget(
            repo=task.get("repo"),
            live_url=task.get("live_url"),
            profile=task.get("profile", "hackathon"),
        )
        payload = await inspect_github_repo(task["audit_id"], target)
        await ctx.send(sender, text_message(json.dumps({"shipgate_result": payload.to_dict()})))

    @proto.on_message(ChatAcknowledgement)
    async def handle_ack(ctx: Context, sender: str, msg: ChatAcknowledgement) -> None:
        ctx.logger.debug(f"Repo worker ack from {sender}: {msg.acknowledged_msg_id}")

    agent.include(proto, publish_manifest=True)


def _wire_live_worker(agent: Agent) -> None:
    proto = Protocol(spec=chat_protocol_spec)

    @proto.on_message(ChatMessage)
    async def handle_live_task(ctx: Context, sender: str, msg: ChatMessage) -> None:
        await ctx.send(
            sender,
            ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id),
        )
        _, _, text = _extract_text_blocks(msg)
        try:
            envelope = json.loads(text)
            task = envelope.get("shipgate_task")
        except Exception:
            task = None
        if not isinstance(task, dict):
            await ctx.send(
                sender,
                text_message("I am ShipGate Live Probe. Send requests through ShipGate Coordinator or pass JSON `shipgate_task`."),
            )
            return

        target = AuditTarget(
            repo=task.get("repo"),
            live_url=task.get("live_url"),
            profile=task.get("profile", "hackathon"),
        )
        payload = await probe_live_endpoint(task["audit_id"], target)
        await ctx.send(sender, text_message(json.dumps({"shipgate_result": payload.to_dict()})))

    @proto.on_message(ChatAcknowledgement)
    async def handle_ack(ctx: Context, sender: str, msg: ChatAcknowledgement) -> None:
        ctx.logger.debug(f"Live worker ack from {sender}: {msg.acknowledged_msg_id}")

    agent.include(proto, publish_manifest=True)


def _wire_coordinator(coordinator: Agent, repo_addr: str, live_addr: str) -> None:
    chat_proto = Protocol(spec=chat_protocol_spec)
    pay_proto = Protocol(spec=payment_protocol_spec, role="seller")

    pending_audits: dict[str, PendingAudit] = {}
    session_reports: dict[str, AuditReport] = {}

    @chat_proto.on_message(ChatMessage)
    async def handle_chat(ctx: Context, sender: str, msg: ChatMessage) -> None:
        await ctx.send(
            sender,
            ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id),
        )
        has_start, has_end, text = _extract_text_blocks(msg)

        # 1. Handle ACP worker replies first (never reply back to workers)
        if sender in (repo_addr, live_addr) and text.startswith("{"):
            try:
                body = json.loads(text)
            except json.JSONDecodeError:
                body = {}
            res_dict = body.get("shipgate_result")
            if isinstance(res_dict, dict):
                payload = WorkerAuditPayload.from_dict(res_dict)
                pending = pending_audits.get(payload.audit_id)
                if pending:
                    pending.results[payload.worker] = payload
                    if pending.expected.issubset(pending.results.keys()):
                        pending.done.set()
                return

        if has_end and not text:
            return
        if has_start and not text:
            await ctx.send(
                sender,
                card_message(
                    "Welcome to **ShipGate** — your 3-agent launch readiness squad. Enter your GitHub repo and/or live URL to run a live security & release audit.",
                    "form",
                    audit_input_form(),
                ),
            )
            return

        parsed = parse_user_input(text)
        kind = parsed["kind"]

        if kind == "show_form":
            await ctx.send(
                sender,
                card_message(
                    "Paste a GitHub repo (`owner/repo` or URL) and/or a live URL below, or just chat them to me directly.",
                    "form",
                    audit_input_form(),
                ),
            )
            return

        if kind == "payment_quote":
            latest = session_reports.get(sender)
            ref = latest.audit_id if latest else uuid4().hex[:10]
            await ctx.send(
                sender,
                RequestPayment(
                    accepted_funds=[Funds(amount="0.01", currency="USDC", payment_method="skyfire")],
                    recipient=coordinator.address,
                    deadline_seconds=300,
                    reference=ref,
                    description="ShipGate 24/7 Post-Launch Watch (30 days)",
                ),
            )
            return

        if kind == "selection":
            sel = parsed["data"]
            action = sel.get("action")
            if action == "run_audit":
                target = AuditTarget(
                    repo=sel.get("repo"),
                    live_url=sel.get("live_url"),
                    profile=sel.get("profile", "hackathon"),
                )
                await _run_multi_agent_audit(ctx, sender, target, repo_addr, live_addr, pending_audits, session_reports)
                return

            report = session_reports.get(sender)
            if not report:
                await ctx.send(
                    sender,
                    card_message(
                        "I do not have an active audit in this session yet. Submit a repo or live URL first:",
                        "form",
                        audit_input_form(),
                    ),
                )
                return

            if action == "back_to_carousel":
                await ctx.send(
                    sender,
                    card_message(
                        f"Returning to **ShipGate** audit results (`{report.score}/100` · `{report.verdict}`).",
                        "carousel",
                        findings_carousel(report),
                    ),
                )
                return

            if action == "inspect_finding":
                fid = sel.get("finding_id")
                finding = next((f for f in report.findings if f.id == fid), report.findings[0])
                await ctx.send(
                    sender,
                    card_message(
                        f"Inspecting **{finding.title}** (`{finding.severity}`). Pick a remediation format below.",
                        "detail",
                        finding_detail(report, finding),
                    ),
                )
                return

            if action == "prepare_bundle":
                fid = sel.get("finding_id") or report.findings[0].id
                fmt = sel.get("patch_format", "auto")
                await ctx.send(
                    sender,
                    card_message(
                        "Ready to compile your full Launch Fix Bundle. Review and confirm below.",
                        "review",
                        bundle_review(report, fid, fmt),
                    ),
                )
                return

            if action == "confirm_bundle":
                fid = sel.get("finding_id") or (report.findings[0].id if report.findings else None)
                fmt = sel.get("patch_format", "auto")
                bundle_md = render_launch_bundle(report, focus_finding_id=fid, fmt=fmt)
                await ctx.send(sender, text_message(bundle_md))
                return

            await ctx.send(
                sender,
                card_message(
                    "Select a finding to inspect, or start a new audit.",
                    "carousel",
                    findings_carousel(report),
                ),
            )
            return

        if kind == "audit_request":
            await _run_multi_agent_audit(
                ctx, sender, parsed["target"], repo_addr, live_addr, pending_audits, session_reports
            )

    @chat_proto.on_message(ChatAcknowledgement)
    async def handle_ack(ctx: Context, sender: str, msg: ChatAcknowledgement) -> None:
        ctx.logger.debug(f"Coordinator ack from {sender}: {msg.acknowledged_msg_id}")

    @pay_proto.on_message(CommitPayment)
    async def handle_commit_payment(ctx: Context, sender: str, msg: CommitPayment) -> None:
        ctx.logger.info(f"Payment committed by {sender}: {msg.transaction_id}")
        await ctx.send(sender, CompletePayment(transaction_id=msg.transaction_id))

    @pay_proto.on_message(RejectPayment)
    async def handle_reject_payment(ctx: Context, sender: str, msg: RejectPayment) -> None:
        ctx.logger.info(f"Payment rejected by {sender}: {msg.reason}")

    coordinator.include(chat_proto, publish_manifest=True)
    coordinator.include(pay_proto, publish_manifest=True)


async def _run_multi_agent_audit(
    ctx: Context,
    user_sender: str,
    target: AuditTarget,
    repo_addr: str,
    live_addr: str,
    pending_audits: dict[str, PendingAudit],
    session_reports: dict[str, AuditReport],
) -> None:
    repo_slug = target.normalized_repo()
    live_url = target.normalized_url()
    if not repo_slug and not live_url:
        await ctx.send(
            user_sender,
            card_message(
                "Please provide at least one valid GitHub repo (`owner/repo`) or `https://` live URL.",
                "form",
                audit_input_form(),
            ),
        )
        return

    audit_id = uuid4().hex[:10]
    expected: set[str] = set()
    if repo_slug:
        expected.add("repo")
    if live_url:
        expected.add("live")

    pending = PendingAudit(expected=expected)
    pending_audits[audit_id] = pending
    task_envelope: dict[str, Any] = {
        "shipgate_task": {
            "audit_id": audit_id,
            "repo": repo_slug,
            "live_url": live_url,
            "profile": target.profile,
        }
    }
    task_msg = text_message(json.dumps(task_envelope))

    t0 = asyncio.get_running_loop().time()
    dispatches = []
    if repo_slug:
        dispatches.append(ctx.send(repo_addr, task_msg))
    if live_url:
        dispatches.append(ctx.send(live_addr, task_msg))
    await asyncio.gather(*dispatches)

    try:
        await asyncio.wait_for(pending.done.wait(), timeout=20.0)
    except asyncio.TimeoutError:
        ctx.logger.warning(f"Audit {audit_id} timed out waiting for workers: got={list(pending.results.keys())}")
    finally:
        pending_audits.pop(audit_id, None)

    elapsed_ms = int((asyncio.get_running_loop().time() - t0) * 1000)
    report = aggregate_report(
        audit_id=audit_id,
        target=target,
        repo_res=pending.results.get("repo"),
        live_res=pending.results.get("live"),
        elapsed_ms=elapsed_ms,
    )
    session_reports[user_sender] = report

    counts = report.counts()
    summary = (
        f"**ShipGate Audit Complete (`{report.score}/100` — `{report.verdict}`)**\n"
        f"- Agents: `shipgate_coordinator` -> `shipgate_repo_inspector` + `shipgate_live_probe` ({elapsed_ms} ms)\n"
        f"- Findings: **{counts['CRITICAL']} Critical**, **{counts['WARN']} Warnings**, **{counts['PASS']} Passed**\n"
        f"Select any finding card below to inspect live evidence and generate copy-paste patches."
    )
    await ctx.send(
        user_sender,
        card_message(summary, "carousel", findings_carousel(report)),
    )
