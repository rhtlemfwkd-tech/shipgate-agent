"""Live HTTPS/TLS, security header, SEO metadata, and MCP endpoint probe."""

from __future__ import annotations

import asyncio
import datetime as dt
import ssl
import socket
import time
from typing import Any
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup

from .models import AuditTarget, Finding, WorkerAuditPayload

REQUIRED_SECURITY_HEADERS = (
    ("strict-transport-security", "HSTS"),
    ("content-security-policy", "CSP"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("x-frame-options", "X-Frame-Options"),
    ("referrer-policy", "Referrer-Policy"),
)


def _check_tls_days_remaining(hostname: str, port: int = 443) -> tuple[int | None, str | None]:
    """Synchronously inspect TLS leaf certificate expiry days."""
    ctx = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=5.0) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
            cert = ssock.getpeercert()
    not_after = cert.get("notAfter") if cert else None
    if not isinstance(not_after, str):
        return None, None
    expires = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
    days = (expires - dt.datetime.now(dt.timezone.utc)).days
    return days, expires.date().isoformat()


async def probe_live_endpoint(
    audit_id: str,
    target: AuditTarget,
    client: httpx.AsyncClient | None = None,
) -> WorkerAuditPayload:
    """Probe a live URL for TLS health, security headers, SEO tags, and optional MCP readiness."""
    t0 = time.monotonic()
    url = target.normalized_url()
    if not url:
        return WorkerAuditPayload(
            audit_id=audit_id,
            worker="live",
            status="skipped",
            target_label="none",
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            findings=[],
        )

    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(
            timeout=12.0,
            follow_redirects=True,
            headers={"User-Agent": "ShipGate-LiveProbe/0.1"},
        )

    findings: list[Finding] = []
    meta: dict[str, Any] = {"requested_url": url}
    try:
        t_req = time.monotonic()
        resp = await client.get(url)
        ttfb_ms = int((time.monotonic() - t_req) * 1000)
        final_url = str(resp.url)
        parsed = urlparse(final_url)
        meta.update(
            {
                "final_url": final_url,
                "status_code": resp.status_code,
                "ttfb_ms": ttfb_ms,
                "scheme": parsed.scheme,
            }
        )

        # 1. Reachability & HTTP status
        if resp.status_code >= 500:
            findings.append(
                Finding(
                    id="live_server_error",
                    source="live",
                    category="Availability",
                    severity="CRITICAL",
                    title=f"Live Endpoint Returned HTTP {resp.status_code}",
                    summary=f"Fetching {final_url} failed with server error HTTP {resp.status_code}.",
                    evidence=f"GET {final_url} -> HTTP {resp.status_code} ({ttfb_ms} ms)",
                    recommendation="Inspect application logs and ensure the primary route returns 200 OK before sharing publicly.",
                    patch_key="checklist",
                )
            )
        elif resp.status_code >= 400:
            findings.append(
                Finding(
                    id="live_client_error",
                    source="live",
                    category="Availability",
                    severity="WARN",
                    title=f"Live Endpoint Returned HTTP {resp.status_code}",
                    summary=f"Endpoint responded with HTTP {resp.status_code}; public visitors may hit an auth wall or missing root route.",
                    evidence=f"GET {final_url} -> HTTP {resp.status_code} ({ttfb_ms} ms)",
                    recommendation="Ensure unauthenticated visitors can view the public landing/demo route with HTTP 200.",
                    patch_key="checklist",
                )
            )
        else:
            findings.append(
                Finding(
                    id="live_http_ok",
                    source="live",
                    category="Availability",
                    severity="PASS",
                    title=f"Live Endpoint Healthy (HTTP {resp.status_code}, {ttfb_ms} ms)",
                    summary=f"{final_url} responded cleanly in {ttfb_ms} ms.",
                    evidence=f"GET {final_url} -> HTTP {resp.status_code} ({ttfb_ms} ms)",
                    recommendation="Set up uptime alerts after launch.",
                    patch_key="checklist",
                )
            )

        # 2. HTTPS & TLS expiry
        if parsed.scheme != "https":
            findings.append(
                Finding(
                    id="live_no_https",
                    source="live",
                    category="Transport Security",
                    severity="CRITICAL",
                    title="Live URL Is Not Served Over HTTPS",
                    summary="Final URL uses plain HTTP, exposing user sessions and failing browser trust checks.",
                    evidence=f"final_url={final_url}",
                    recommendation="Enable TLS (Caddy/Cloudflare/Vercel/Nginx + Let's Encrypt) and redirect HTTP to HTTPS.",
                    patch_key="nginx_headers",
                )
            )
        else:
            try:
                host = parsed.hostname or ""
                port = parsed.port or 443
                if host:
                    days, exp_iso = await asyncio.to_thread(_check_tls_days_remaining, host, port)
                    meta["tls_days_remaining"] = days
                    meta["tls_expires"] = exp_iso
                    if days is not None and days < 14:
                        findings.append(
                            Finding(
                                id="live_tls_expiring",
                                source="live",
                                category="Transport Security",
                                severity="WARN",
                                title=f"TLS Certificate Expires Soon ({days} days)",
                                summary=f"TLS cert for {host} expires on {exp_iso}.",
                                evidence=f"TLS peer cert notAfter={exp_iso} ({days}d left)",
                                recommendation="Verify automatic certificate renewal (certbot/ACME) before launch.",
                                patch_key="checklist",
                            )
                        )
                    elif days is not None:
                        findings.append(
                            Finding(
                                id="live_tls_ok",
                                source="live",
                                category="Transport Security",
                                severity="PASS",
                                title=f"Valid HTTPS & TLS Certificate ({days}d remaining)",
                                summary=f"TLS certificate for {host} is valid until {exp_iso}.",
                                evidence=f"TLS peer cert notAfter={exp_iso} ({days}d left)",
                                recommendation="Keep ACME auto-renewal active.",
                                patch_key="checklist",
                            )
                        )
            except Exception:
                # Non-fatal if socket probe is blocked in sandboxed test environment
                pass

        # 3. Security headers check
        lower_headers = {k.lower(): v for k, v in resp.headers.items()}
        missing_headers = [label for key, label in REQUIRED_SECURITY_HEADERS if key not in lower_headers]
        meta["missing_security_headers"] = missing_headers
        if len(missing_headers) >= 3:
            findings.append(
                Finding(
                    id="live_missing_security_headers",
                    source="live",
                    category="HTTP Security Headers",
                    severity="WARN",
                    title=f"Missing {len(missing_headers)} Core Security Headers",
                    summary=f"Response lacks: {', '.join(missing_headers)}.",
                    evidence=f"Checked {final_url} response headers; absent: {', '.join(missing_headers)}",
                    recommendation="Add HSTS, CSP, X-Content-Type-Options, X-Frame-Options, and Referrer-Policy at your reverse proxy or app middleware.",
                    patch_key="nginx_headers",
                )
            )
        elif missing_headers:
            findings.append(
                Finding(
                    id="live_partial_security_headers",
                    source="live",
                    category="HTTP Security Headers",
                    severity="WARN",
                    title=f"Missing {len(missing_headers)} Recommended Header(s)",
                    summary=f"Present headers look solid, but {', '.join(missing_headers)} is missing.",
                    evidence=f"Absent headers: {', '.join(missing_headers)}",
                    recommendation="Add remaining headers to harden browser isolation.",
                    patch_key="nextjs_headers",
                )
            )
        else:
            findings.append(
                Finding(
                    id="live_security_headers_ok",
                    source="live",
                    category="HTTP Security Headers",
                    severity="PASS",
                    title="All 5 Core Security Headers Present",
                    summary="HSTS, CSP, X-Content-Type-Options, X-Frame-Options, and Referrer-Policy are set.",
                    evidence=f"Verified 5/5 headers on {final_url}",
                    recommendation="Periodically audit CSP directives as scripts evolve.",
                    patch_key="checklist",
                )
            )

        # 4. HTML / SEO / OpenGraph metadata check
        ctype = lower_headers.get("content-type", "")
        if "text/html" in ctype:
            soup = BeautifulSoup(resp.text[:250_000], "html.parser")
            title_tag = soup.title.string.strip() if soup.title and soup.title.string else ""
            meta_desc = soup.find("meta", attrs={"name": "description"})
            og_title = soup.find("meta", attrs={"property": "og:title"})
            og_image = soup.find("meta", attrs={"property": "og:image"})
            missing_seo = []
            if not title_tag:
                missing_seo.append("<title>")
            if not (meta_desc and meta_desc.get("content")):
                missing_seo.append("meta[description]")
            if not (og_title and og_title.get("content")):
                missing_seo.append("og:title")
            if not (og_image and og_image.get("content")):
                missing_seo.append("og:image")
            meta["missing_seo"] = missing_seo
            if missing_seo:
                findings.append(
                    Finding(
                        id="live_missing_social_meta",
                        source="live",
                        category="Launch SEO & Sharing",
                        severity="WARN",
                        title="Incomplete Social Share / OpenGraph Metadata",
                        summary=f"Missing {', '.join(missing_seo)} — shared links on X/Discord/Slack will lack rich previews.",
                        evidence=f"Parsed HTML <head> of {final_url}; missing: {', '.join(missing_seo)}",
                        recommendation="Add title, description, og:title, and og:image tags before posting your launch link.",
                        patch_key="seo_meta",
                    )
                )
            else:
                findings.append(
                    Finding(
                        id="live_social_meta_ok",
                        source="live",
                        category="Launch SEO & Sharing",
                        severity="PASS",
                        title="Rich Launch & OpenGraph Metadata Present",
                        summary=f"Title ('{title_tag[:50]}') and OpenGraph preview tags are configured.",
                        evidence=f"Verified title, description, og:title, og:image on {final_url}",
                        recommendation="Preview your share card before posting.",
                        patch_key="checklist",
                    )
                )

        # 5. Optional MCP / Agentic endpoint probe when profile == "mcp"
        if target.profile == "mcp":
            base = f"{parsed.scheme}://{parsed.netloc}"
            mcp_hits: list[str] = []
            for probe_path in ("/mcp", "/sse", "/.well-known/mcp.json", "/.well-known/agent.json"):
                try:
                    pr = await client.get(f"{base}{probe_path}")
                    if pr.status_code < 500 and pr.status_code != 404:
                        mcp_hits.append(f"{probe_path} -> HTTP {pr.status_code}")
                except Exception:
                    continue
            meta["mcp_probes"] = mcp_hits
            if mcp_hits:
                findings.append(
                    Finding(
                        id="live_mcp_discovered",
                        source="live",
                        category="MCP / Agentic Readiness",
                        severity="PASS",
                        title="MCP / Agent Discovery Endpoint Reachable",
                        summary=f"Detected live agentic endpoint(s): {', '.join(mcp_hits)}.",
                        evidence="; ".join(mcp_hits),
                        recommendation="Confirm authentication and rate limits are documented for external callers.",
                        patch_key="checklist",
                    )
                )
            else:
                findings.append(
                    Finding(
                        id="live_mcp_not_found",
                        source="live",
                        category="MCP / Agentic Readiness",
                        severity="WARN",
                        title="No Standard MCP / Agent Discovery Endpoint Found",
                        summary="Probed /mcp, /sse, /.well-known/mcp.json, and /.well-known/agent.json; all returned 404 or failed.",
                        evidence=f"Base probed: {base}",
                        recommendation="Expose a documented `/mcp` or `/.well-known/agent.json` endpoint if publishing an agentic service.",
                        patch_key="checklist",
                    )
                )

        return WorkerAuditPayload(
            audit_id=audit_id,
            worker="live",
            status="ok",
            target_label=final_url,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            findings=findings,
            metadata=meta,
        )
    except Exception as exc:
        return WorkerAuditPayload(
            audit_id=audit_id,
            worker="live",
            status="error",
            target_label=url,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            error=str(exc),
            findings=[
                Finding(
                    id="live_unreachable",
                    source="live",
                    category="Availability",
                    severity="CRITICAL",
                    title="Live Endpoint Unreachable",
                    summary=f"Could not connect to {url}: {exc}",
                    evidence=f"GET {url} raised {type(exc).__name__}: {exc}",
                    recommendation="Verify DNS, TLS, and public hosting status before sharing the URL.",
                    patch_key="checklist",
                )
            ],
        )
    finally:
        if owns_client:
            await client.aclose()
