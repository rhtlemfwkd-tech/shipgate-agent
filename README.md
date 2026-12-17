![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3) ![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1) ![tag:chatprotocol](https://img.shields.io/badge/chatprotocol-1D3BD4)

# ShipGate — Autonomous 3-Agent Launch Readiness Squad

**ShipGate** is a 3-agent launch readiness and security audit squad built for **Agentverse** and **ASI:One** using the **Agent Chat Protocol (ACP)**, **ASI:One Interactive Cards**, and the **Fetch.ai Payment Protocol**.

Instead of shipping a hackathon project, SaaS landing page, or open-source repo blind, builders hire ShipGate directly inside an ASI:One conversation—no custom frontend or API keys required—to audit both their **GitHub repository** and **live HTTPS endpoint** in seconds and receive copy-pasteable remediation patches.

## Multi-Agent Architecture

| Agent Name | Role | Protocol | Default Local Port |
| :--- | :--- | :--- | :---: |
| `shipgate_coordinator` | Orchestrates parallel ACP worker tasks, aggregates readiness score (`0–100`), drives Interactive Cards (`form` → `carousel` → `detail` → `review`), and handles optional 24/7 watch quotes via Payment Protocol. | ACP (`AgentChatProtocol`), Payment (`AgentPaymentProtocol`) | `8000` |
| `shipgate_repo_inspector` | Queries GitHub REST API for root secret exposure (`.env`, `.pem`, keys), README quickstart completeness, SPDX license, `SECURITY.md`, CI workflows, and live CVE checks against `api.osv.dev` for pinned dependencies. | ACP (`AgentChatProtocol`) | `8001` |
| `shipgate_live_probe` | Probes the live URL for HTTP status/TTFB, HTTPS & TLS certificate expiry days, 5 core HTTP security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), OpenGraph/SEO metadata, and `/mcp` / `/.well-known` discovery. | ACP (`AgentChatProtocol`) | `8002` |

### Live Deployed Agents (Agentverse & ASI:One)

- **ASI:One Live Agent**: [`ShipGate (@shipgate)`](https://asi1.ai/ai/agent1qdg2hutqape38pu72d0c58rmxtvgc9j57ak6xlwd7lndcuzk2pjvxhrjxj3) (`https://asi1.ai/ai/agent1qdg2hutqape38pu72d0c58rmxtvgc9j57ak6xlwd7lndcuzk2pjvxhrjxj3`)
- **Coordinator (`ShipGate`)**: [`agent1qdg2hutqape38pu72d0c58rmxtvgc9j57ak6xlwd7lndcuzk2pjvxhrjxj3`](https://agentverse.ai/agents/details/agent1qdg2hutqape38pu72d0c58rmxtvgc9j57ak6xlwd7lndcuzk2pjvxhrjxj3/profile)
- **Repo Inspector**: [`agent1qtz4xfdxklkuufdqmcauch0p0xlzwn9jezavulh8xpv95p7cy0mc5y79nyn`](https://agentverse.ai/agents/details/agent1qtz4xfdxklkuufdqmcauch0p0xlzwn9jezavulh8xpv95p7cy0mc5y79nyn/profile)
- **Live Probe**: [`agent1qgwndvjlwjlfja06eh7slp2x54utp5x8cakplx4hj4fa0skl7jv0u35d4as`](https://agentverse.ai/agents/details/agent1qgwndvjlwjlfja06eh7slp2x54utp5x8cakplx4hj4fa0skl7jv0u35d4as/profile)

*(In local smoke mode, addresses are deterministically derived from `SHIPGATE_SEED_PREFIX` at startup.)*

## Why Hire ShipGate?

- **Zero Hallucination**: Every finding cites the exact HTTP status code, missing header name, file path, TLS expiry date, or OSV advisory ID observed live.
- **Full Workflow Inside ASI:One**:
  1. **Form Card**: Submit a GitHub repo (`owner/repo` or URL), live URL, and launch profile (`hackathon`, `saas`, `oss`, `mcp`) — or chat naturally.
  2. **Carousel Card**: Browse prioritized `CRITICAL`, `WARN`, and `PASS` findings with severity badges.
  3. **Detail Card**: Inspect live evidence and choose a remediation format (`auto`, `nginx_headers`, `nextjs_headers`, `security_md`).
  4. **Review Card**: Confirm and generate the full Markdown Launch Readiness Report + copy-paste patches (plus optional `0.01 USDC` continuous watch quote via Payment Protocol).

## Quickstart (Python 3.10–3.13)

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Run Unit Tests (Offline, Mocked Transport)

```bash
pytest -v
```

### Run Live End-to-End 3-Agent ACP Smoke Test

Spawns all 3 agents plus a smoke client communicating over real ACP `ChatMessage` / `ChatAcknowledgement` exchanges against live GitHub, OSV.dev, and HTTPS targets:

```bash
python -m shipgate.demo_client fastapi/fastapi https://example.com
```

### Run the 3-Agent Squad for Agentverse Mailbox / ASI:One

Set a unique `SHIPGATE_SEED_PREFIX` and your `AGENTVERSE_API_KEY` (or connect via the printed Local Agent Inspector URLs):

```bash
export SHIPGATE_SEED_PREFIX="your-unique-secret-seed-prefix"
export AGENTVERSE_API_KEY="your-agentverse-api-key"
export SHIPGATE_MAILBOX="1"
python -m shipgate.run_squad
```

*(Optional: set `GITHUB_TOKEN` to raise GitHub REST API rate limits from 60/hr to 5,000/hr.)*
