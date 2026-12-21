"""Turn scan results into severity-rated findings."""

from __future__ import annotations

from dataclasses import dataclass

from .classify import risky_reason
from .scanner import HostResult


@dataclass
class Finding:
    severity: str  # "high" | "medium" | "low" | "info"
    host: str
    port: int | None
    title: str
    detail: str

    def as_dict(self) -> dict:
        return {
            "severity": self.severity,
            "host": self.host,
            "port": self.port,
            "title": self.title,
            "detail": self.detail,
        }


def build_findings(results: list[HostResult]) -> list[Finding]:
    """One finding per risky open port, plus an info summary."""
    findings: list[Finding] = []
    for host in results:
        for port in host.open_ports:
            risky = risky_reason(port.port)
            if risky is None:
                continue
            severity, reason = risky
            findings.append(
                Finding(
                    severity=severity,
                    host=host.ip,
                    port=port.port,
                    title=f"Risky port open: {port.port}/{port.service}",
                    detail=reason,
                )
            )
        if not host.open_ports:
            findings.append(
                Finding(
                    severity="info",
                    host=host.ip,
                    port=None,
                    title="No open ports in scanned set",
                    detail="No ports in the scanned set responded.",
                )
            )
    severity_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: (severity_rank[f.severity], f.host, f.port or 0))
    return findings
