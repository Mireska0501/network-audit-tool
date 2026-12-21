"""TCP connect scan with banner grab and reverse DNS.

Only does a TCP connect (no raw packets, no SYN scan, no
exploits). Banner grabbing only reads what the service sends
on connect; it sends nothing.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .classify import classify_host, classify_port


@dataclass
class PortResult:
    port: int
    service: str
    state: str  # "open" or "closed"
    banner: str = ""

    def as_dict(self) -> dict:
        return {
            "port": self.port,
            "service": self.service,
            "state": self.state,
            "banner": self.banner,
        }


@dataclass
class HostResult:
    ip: str
    hostname: str | None = None
    ports: list[PortResult] = field(default_factory=list)
    classification: str = "unknown"

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.state == "open"]

    def as_dict(self) -> dict:
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "classification": self.classification,
            "ports": [p.as_dict() for p in self.ports],
        }


def reverse_dns(ip: str) -> str | None:
    """Reverse-DNS lookup; None when there is no PTR record."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return None


def grab_banner(sock: socket.socket, timeout: float = 0.5) -> str:
    """Read up to 512 bytes a service sends on connect, then stop.

    Returns a cleaned single-line string, or "" on timeout / error.
    """
    try:
        sock.settimeout(timeout)
        data = sock.recv(512)
    except (socket.timeout, OSError):
        return ""
    if not data:
        return ""
    # Keep only printable text, one line.
    text = data.decode("utf-8", errors="replace")
    text = "".join(ch for ch in text if ch.isprintable() or ch in " \t")
    return text.strip()[:200]


def scan_port(ip: str, port: int, timeout: float = 0.5) -> PortResult:
    """TCP-connect scan of one port; banner grab if it is open."""
    service, _ = classify_port(port)
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            banner = grab_banner(sock, timeout=timeout)
            return PortResult(port=port, service=service, state="open", banner=banner)
    except (socket.timeout, ConnectionRefusedError, OSError):
        return PortResult(port=port, service=service, state="closed")


def scan_host(
    ip: str, ports: list[int], timeout: float = 0.5, workers: int = 20
) -> HostResult:
    """Scan one host across *ports* in parallel."""
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda p: scan_port(ip, p, timeout), ports))
    results.sort(key=lambda r: r.port)
    open_ports = [r.port for r in results if r.state == "open"]
    return HostResult(
        ip=ip,
        hostname=reverse_dns(ip),
        ports=results,
        classification=classify_host(open_ports),
    )


def scan_hosts(
    ips: list[str], ports: list[int], timeout: float = 0.5, workers: int = 20
) -> list[HostResult]:
    """Scan several hosts; results are returned in input order."""
    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ips)))) as pool:
        return list(
            pool.map(lambda ip: scan_host(ip, ports, timeout, workers), ips)
        )
