"""Command-line interface for network-audit."""

from __future__ import annotations

import argparse
import sys

from .checklist import generate_checklist
from .classify import COMMON_PORTS
from .findings import build_findings
from .reporters import write_report
from .scanner import scan_hosts
from .targets import parse_ports, parse_target

DEFAULT_PORTS = ",".join(str(p) for p in sorted(COMMON_PORTS))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="network-audit",
        description=(
            "Small-network / data-centre audit: TCP connect scan of "
            "common ports, risky-port findings, and a data-centre "
            "audit checklist. Only scan networks you own or are "
            "authorised to audit."
        ),
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="IP, hostname, CIDR (127.0.0.0/30) or range (127.0.0.1-127.0.0.5)",
    )
    parser.add_argument(
        "--ports",
        default=DEFAULT_PORTS,
        help=f"ports to scan, e.g. '22,80,443' or '80-85' (default: common ports)",
    )
    parser.add_argument(
        "--common-ports",
        action="store_true",
        help="scan the built-in common-port set (same as the default)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=0.5,
        help="connect / banner timeout in seconds (default: 0.5)",
    )
    parser.add_argument(
        "--format",
        dest="fmt",
        choices=["json", "csv", "md"],
        default=None,
        help="report format (default: inferred from --output, else md)",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="write the report to this file (default: print to stdout)",
    )
    parser.add_argument(
        "--checklist",
        action="store_true",
        help="print the data-centre audit checklist instead of scanning",
    )
    parser.add_argument(
        "--checklist-site",
        default="Site",
        help="site name printed on the checklist (default: Site)",
    )
    parser.add_argument(
        "--checklist-output",
        default=None,
        help="write the checklist to this file instead of stdout",
    )
    return parser


def _infer_format(fmt: str | None, output: str | None) -> str:
    if fmt:
        return fmt
    if output:
        ext = output.rsplit(".", 1)[-1].lower() if "." in output else ""
        if ext in ("json", "csv", "md", "markdown"):
            return "md" if ext == "markdown" else ext
    return "md"


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.checklist:
        text = generate_checklist(site=args.checklist_site)
        if args.checklist_output:
            with open(args.checklist_output, "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"Checklist written to {args.checklist_output}")
        else:
            print(text)
        return 0

    if not args.target:
        print("error: a target is required (or use --checklist)", file=sys.stderr)
        return 2

    try:
        ips = parse_target(args.target)
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.timeout <= 0:
        print("error: --timeout must be > 0", file=sys.stderr)
        return 2

    print(
        f"Scanning {len(ips)} host(s) × {len(ports)} port(s) "
        f"(timeout {args.timeout}s)…",
        file=sys.stderr,
    )
    results = scan_hosts(ips, ports, timeout=args.timeout)
    findings = build_findings(results)
    fmt = _infer_format(args.fmt, args.output)
    text = write_report(results, findings, fmt, path=args.output)

    if args.output:
        high = sum(1 for f in findings if f.severity == "high")
        medium = sum(1 for f in findings if f.severity == "medium")
        print(
            f"Report written to {args.output} — "
            f"{len(results)} host(s), "
            f"{sum(len(r.open_ports) for r in results)} open port(s), "
            f"{high} high / {medium} medium finding(s)",
            file=sys.stderr,
        )
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
