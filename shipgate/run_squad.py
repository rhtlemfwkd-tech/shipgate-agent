"""Run the 3-agent ShipGate ACP squad across isolated worker processes."""

from __future__ import annotations

import json
import multiprocessing as mp
import os
import signal
import sys
import time
from pathlib import Path

from .agents import build_role_agent, squad_addresses


def _run_role(
    role: str,
    use_mailbox: bool,
    base_port: int,
    seed_prefix: str | None,
    readme_dir: str,
    extra_routes: dict[str, str] | None,
) -> None:
    agent = build_role_agent(
        role,
        use_mailbox=use_mailbox,
        base_port=base_port,
        seed_prefix=seed_prefix,
        readme_dir=readme_dir,
        extra_routes=extra_routes,
    )
    agent.run()


def main() -> None:
    use_mailbox = os.environ.get("SHIPGATE_MAILBOX", "0") == "1"
    base_port = int(os.environ.get("SHIPGATE_BASE_PORT", "8000"))
    seed_prefix = os.environ.get("SHIPGATE_SEED_PREFIX")
    raw_routes = os.environ.get("SHIPGATE_EXTRA_ROUTES", "").strip()
    extra_routes = json.loads(raw_routes) if raw_routes else None
    readme_dir = str(Path(__file__).resolve().parents[1])

    addrs = squad_addresses(seed_prefix)
    print(
        f"[ShipGate] Starting 3-agent ACP squad (mailbox={use_mailbox}):\n"
        f"  - coordinator:    {addrs['coordinator']} (port {base_port})\n"
        f"  - repo_inspector: {addrs['repo']} (port {base_port + 1})\n"
        f"  - live_probe:     {addrs['live']} (port {base_port + 2})",
        flush=True,
    )

    ctx = mp.get_context("spawn")
    procs = [
        ctx.Process(
            target=_run_role,
            args=(role, use_mailbox, base_port, seed_prefix, readme_dir, extra_routes),
            daemon=False,
        )
        for role in ("repo", "live", "coordinator")
    ]
    for p in procs:
        p.start()
        time.sleep(0.3)

    def _stop(_sig: int, _frame: object) -> None:
        for p in procs:
            if p.is_alive():
                p.terminate()
        for p in procs:
            p.join(timeout=5)
        sys.exit(0)

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    for p in procs:
        p.join()


if __name__ == "__main__":
    main()
