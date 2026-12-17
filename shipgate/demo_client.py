"""End-to-end ACP smoke client driving the 3-agent ShipGate squad and card flow."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from uagents import Agent, Context, Protocol
from uagents.resolver import RulesBasedResolver
from uagents_core.contrib.protocols.chat import (
    ChatAcknowledgement,
    ChatMessage,
    MetadataContent,
    TextContent,
    chat_protocol_spec,
)

from .agents import squad_addresses


def run_e2e_smoke(
    repo: str = "fastapi/fastapi",
    live_url: str = "https://example.com",
    base_port: int = 8130,
) -> dict:
    """Spawn the 3-agent squad subprocess and verify form -> carousel -> detail -> review -> bundle over ACP."""
    seed_prefix = f"shipgate-smoke-{base_port}"
    coord_addr = squad_addresses(seed_prefix)["coordinator"]

    client_port = base_port + 3
    client_seed = f"{seed_prefix}-client"
    rules = {coord_addr: f"http://127.0.0.1:{base_port}/submit"}
    client_agent = Agent(
        name="shipgate_smoke_client",
        seed=client_seed,
        port=client_port,
        endpoint=[f"http://127.0.0.1:{client_port}/submit"],
        resolve=RulesBasedResolver(rules),
        publish_agent_details=False,
    )

    proto = Protocol(spec=chat_protocol_spec)
    transcript: list[dict] = []
    stage = {"step": 0}
    result_box: dict = {}

    @client_agent.on_event("startup")
    async def kick_off(ctx: Context) -> None:
        await asyncio.sleep(2.5)
        await ctx.send(
            coord_addr,
            ChatMessage(
                timestamp=datetime.now(timezone.utc),
                msg_id=uuid4(),
                content=[
                    TextContent(
                        type="text",
                        text=f"Audit https://github.com/{repo} and {live_url} for saas launch",
                    )
                ],
            ),
        )

    @proto.on_message(ChatMessage)
    async def on_msg(ctx: Context, sender: str, msg: ChatMessage) -> None:
        await ctx.send(
            sender,
            ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id),
        )
        texts = [c.text for c in msg.content if isinstance(c, TextContent)]
        cards = [c.metadata for c in msg.content if isinstance(c, MetadataContent)]
        transcript.append({"texts": texts, "cards": cards})

        if cards:
            meta = cards[0]
            kind = meta.get("card_kind")
            payload = json.loads(meta["card_payload"])
            if kind == "carousel" and stage["step"] == 0:
                stage["step"] = 1
                sel = payload["items"][0]["primary_cta"]["selection"]
                await ctx.send(
                    coord_addr,
                    ChatMessage(
                        timestamp=datetime.now(timezone.utc),
                        msg_id=uuid4(),
                        content=[TextContent(type="text", text=json.dumps(sel))],
                    ),
                )
            elif kind == "detail" and stage["step"] == 1:
                stage["step"] = 2
                cta_sel = dict(payload["ctas"][0]["selection"])
                cta_sel["patch_format"] = "nginx_headers"
                await ctx.send(
                    coord_addr,
                    ChatMessage(
                        timestamp=datetime.now(timezone.utc),
                        msg_id=uuid4(),
                        content=[TextContent(type="text", text=json.dumps(cta_sel))],
                    ),
                )
            elif kind == "review" and stage["step"] == 2:
                stage["step"] = 3
                sel = payload["approve_cta"]["selection"]
                await ctx.send(
                    coord_addr,
                    ChatMessage(
                        timestamp=datetime.now(timezone.utc),
                        msg_id=uuid4(),
                        content=[TextContent(type="text", text=json.dumps(sel))],
                    ),
                )
        elif stage["step"] == 3:
            result_box.update(
                {
                    "status": "PASS",
                    "coordinator_address": coord_addr,
                    "steps_completed": stage["step"],
                    "card_kinds": [m["cards"][0]["card_kind"] for m in transcript if m["cards"]],
                    "carousel_title": json.loads(transcript[0]["cards"][0]["card_payload"])["title"],
                    "final_report_preview": transcript[-1]["texts"][0][:650],
                }
            )
            os.kill(os.getpid(), 2)

    @proto.on_message(ChatAcknowledgement)
    async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement) -> None:
        pass

    client_agent.include(proto, publish_manifest=True)

    env = os.environ.copy()
    env["SHIPGATE_MAILBOX"] = "0"
    env["SHIPGATE_BASE_PORT"] = str(base_port)
    env["SHIPGATE_SEED_PREFIX"] = seed_prefix
    env["SHIPGATE_EXTRA_ROUTES"] = json.dumps({client_agent.address: f"http://127.0.0.1:{client_port}/submit"})
    src_dir = str(Path(__file__).resolve().parents[1])

    squad_proc = subprocess.Popen(
        [sys.executable, "-m", "shipgate.run_squad"],
        cwd=src_dir,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        time.sleep(2.5)
        try:
            client_agent.run()
        except SystemExit:
            pass
    finally:
        squad_proc.terminate()
        try:
            squad_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            squad_proc.kill()

    if not result_box:
        out, _ = squad_proc.communicate(timeout=2)
        raise RuntimeError(f"Smoke test did not finish cleanly. Squad log:\n{out}")
    return result_box


def main() -> None:
    repo = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("SHIPGATE_TEST_REPO", "fastapi/fastapi")
    live_url = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("SHIPGATE_TEST_URL", "https://example.com")
    res = run_e2e_smoke(repo=repo, live_url=live_url)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
