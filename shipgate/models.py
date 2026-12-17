"""Shared data models for the ShipGate 3-agent launch readiness squad."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Literal

Severity = Literal["CRITICAL", "WARN", "PASS"]
TargetProfile = Literal["hackathon", "saas", "oss", "mcp"]


@dataclass
class AuditTarget:
    """Normalized inputs for a ShipGate launch readiness audit."""

    repo: str | None = None
    live_url: str | None = None
    profile: TargetProfile = "hackathon"

    def normalized_repo(self) -> str | None:
        if not self.repo:
            return None
        raw = self.repo.strip().rstrip("/")
        if raw.startswith("https://github.com/"):
            raw = raw[len("https://github.com/") :]
        elif raw.startswith("http://github.com/"):
            raw = raw[len("http://github.com/") :]
        if raw.endswith(".git"):
            raw = raw[:-4]
        parts = [p for p in raw.split("/") if p]
        if len(parts) >= 2:
            return f"{parts[0]}/{parts[1]}"
        return None

    def normalized_url(self) -> str | None:
        if not self.live_url:
            return None
        raw = self.live_url.strip()
        if not raw:
            return None
        if not raw.startswith(("http://", "https://")):
            raw = f"https://{raw}"
        return raw


@dataclass
class Finding:
    """Single verifiable audit finding backed by live tool evidence."""

    id: str
    source: Literal["repo", "live"]
    category: str
    severity: Severity
    title: str
    summary: str
    evidence: str
    recommendation: str
    patch_key: str = "checklist"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(**data)


@dataclass
class WorkerAuditPayload:
    """Structured JSON payload exchanged between Coordinator and Worker ACP agents."""

    audit_id: str
    worker: Literal["repo", "live"]
    status: Literal["ok", "skipped", "error"]
    target_label: str
    elapsed_ms: int
    findings: list[Finding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "audit_id": self.audit_id,
            "worker": self.worker,
            "status": self.status,
            "target_label": self.target_label,
            "elapsed_ms": self.elapsed_ms,
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WorkerAuditPayload":
        return cls(
            audit_id=data["audit_id"],
            worker=data["worker"],
            status=data["status"],
            target_label=data["target_label"],
            elapsed_ms=int(data["elapsed_ms"]),
            findings=[Finding.from_dict(f) for f in data.get("findings", [])],
            metadata=data.get("metadata", {}),
            error=data.get("error"),
        )


@dataclass
class AuditReport:
    """Aggregated multi-agent ShipGate launch readiness report."""

    audit_id: str
    target: AuditTarget
    score: int
    verdict: Literal["READY", "FIX_RECOMMENDED", "BLOCKED"]
    findings: list[Finding]
    repo_metadata: dict[str, Any] = field(default_factory=dict)
    live_metadata: dict[str, Any] = field(default_factory=dict)
    elapsed_ms: int = 0

    def counts(self) -> dict[str, int]:
        out = {"CRITICAL": 0, "WARN": 0, "PASS": 0}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out
