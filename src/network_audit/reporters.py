"""Report scan results as JSON, CSV, or Markdown."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone

from .findings import Finding
from .scanner import HostResult


def _summary(results: list[HostResult], findings: list[Finding]) -> dict:
    return {
        "hosts_scanned": len(results),
        "hosts_with_open_ports": sum(1 for r in results if r.open_ports),
        "open_ports": sum(len(r.open_ports) for r in results),
        "findings": {
            "high": sum(1 for f in findings if f.severity == "high"),
            "medium": sum(1 for f in findings if f.severity == "medium"),
            "low": sum(1 for f in findings if f.severity == "low"),
            "info": sum(1 for f in findings if f.severity == "info"),
        },
    }


def to_json(results: list[HostResult], findings: list[Finding]) -> str:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "network-audit",
        "summary": _summary(results, findings),
        "hosts": [r.as_dict() for r in results],
        "findings": [f.as_dict() for f in findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def to_csv(results: list[HostResult], findings: list[Finding]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ip", "hostname", "classification", "port", "service", "state", "banner"])
    for host in results:
        for port in host.ports:
            writer.writerow(
                [
                    host.ip,
                    host.hostname or "",
                    host.classification,
                    port.port,
                    port.service,
                    port.state,
                    port.banner,
                ]
            )
    writer.writerow([])
    writer.writerow(["severity", "host", "port", "title", "detail"])
    for finding in findings:
        writer.writerow(
            [
                finding.severity,
                finding.host,
                finding.port if finding.port is not None else "",
                finding.title,
                finding.detail,
            ]
        )
    return buf.getvalue()


def to_markdown(results: list[HostResult], findings: list[Finding]) -> str:
    lines = [
        "# Network Audit Report",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat()} (UTC)",
        "",
        "## Summary",
        "",
    ]
    summary = _summary(results, findings)
    lines += [
        f"- Hosts scanned: {summary['hosts_scanned']}",
        f"- Hosts with open ports: {summary['hosts_with_open_ports']}",
        f"- Open ports: {summary['open_ports']}",
        f"- Findings — high: {summary['findings']['high']}, "
        f"medium: {summary['findings']['medium']}, "
        f"low: {summary['findings']['low']}, "
        f"info: {summary['findings']['info']}",
        "",
        "## Hosts",
        "",
        "| IP | Hostname | Classification | Open ports |",
        "| --- | --- | --- | --- |",
    ]
    for host in results:
        open_ports = ", ".join(
            f"{p.port}/{p.service}" for p in host.open_ports
        ) or "—"
        lines.append(
            f"| {host.ip} | {host.hostname or '—'} | {host.classification} "
            f"| {open_ports} |"
        )
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No findings.")
    for finding in findings:
        port = f":{finding.port}" if finding.port is not None else ""
        lines.append(
            f"- **[{finding.severity.upper()}]** {finding.host}{port} — "
            f"{finding.title}: {finding.detail}"
        )
    lines += [
        "",
        "> Ethics: this report covers only networks you own or are "
        "authorised to audit.",
        "",
    ]
    return "\n".join(lines)


def write_report(
    results: list[HostResult],
    findings: list[Finding],
    fmt: str,
    path: str | None = None,
) -> str:
    """Render a report; write it to *path* if given, return the text."""
    if fmt == "json":
        text = to_json(results, findings)
    elif fmt == "csv":
        text = to_csv(results, findings)
    elif fmt == "md":
        text = to_markdown(results, findings)
    else:
        raise ValueError(f"unknown format: {fmt!r} (use json, csv, or md)")
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    return text
