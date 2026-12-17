# Security Policy

## Scope & Architecture

ShipGate performs strictly **read-only** public inspections:

- **GitHub Inspector**: Calls public GitHub REST endpoints (`api.github.com`) and `api.osv.dev` batch vulnerability queries. Never clones arbitrary repositories or executes untrusted code.
- **Live Endpoint Probe**: Performs bounded HTTP `GET` requests and TLS certificate handshakes against user-supplied `http(s)://` URLs. Never executes browser scripts or stores credentials.
- **Secret Hygiene**: `AGENTVERSE_API_KEY`, `SHIPGATE_SEED_PREFIX`, and optional `GITHUB_TOKEN` are supplied exclusively via environment variables and are never logged or returned in audit outputs.

## Reporting a Vulnerability

If you discover a security issue in ShipGate, please open a private security advisory on GitHub (`Security` -> `Advisories`) rather than posting sensitive details in a public issue.
