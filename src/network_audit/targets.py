"""Parse scan targets and port lists.

Accepts a single IP / hostname, a CIDR block, or an IP range
(``192.168.1.1-192.168.1.10``). CIDR expansion is capped so a
typo cannot turn into a scan of thousands of hosts.
"""

from __future__ import annotations

import ipaddress
import re
import socket

MAX_HOSTS = 256


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def parse_target(target: str) -> list[str]:
    """Return a list of IP addresses for *target*.

    Raises ValueError for invalid input or for a range larger
    than MAX_HOSTS.
    """
    target = target.strip()
    if not target:
        raise ValueError("empty target")

    # CIDR, e.g. 127.0.0.0/30
    if "/" in target:
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid CIDR: {target}") from exc
        hosts = [str(ip) for ip in network.hosts()]
        # /31 and /32 have no usable .hosts() in the usual sense;
        # fall back to all addresses in the network.
        if not hosts:
            hosts = [str(ip) for ip in network]
        if len(hosts) > MAX_HOSTS:
            raise ValueError(
                f"CIDR {target} expands to {len(hosts)} hosts "
                f"(limit {MAX_HOSTS})"
            )
        return hosts

    # Range, e.g. 127.0.0.1-127.0.0.5
    if "-" in target and not target.startswith("-"):
        start, _, end = target.partition("-")
        start, end = start.strip(), end.strip()
        if _is_ip(start) and _is_ip(end):
            start_ip = ipaddress.ip_address(start)
            end_ip = ipaddress.ip_address(end)
            if int(end_ip) < int(start_ip):
                raise ValueError(f"invalid range: {target} (end < start)")
            hosts = [
                str(ipaddress.ip_address(n))
                for n in range(int(start_ip), int(end_ip) + 1)
            ]
            if len(hosts) > MAX_HOSTS:
                raise ValueError(
                    f"range {target} expands to {len(hosts)} hosts "
                    f"(limit {MAX_HOSTS})"
                )
            return hosts

    # Single IP
    if _is_ip(target):
        return [target]

    # Hostname — resolve it once, return the resolved address.
    try:
        return [socket.gethostbyname(target)]
    except socket.gaierror as exc:
        raise ValueError(f"cannot resolve host: {target}") from exc


def parse_ports(spec: str) -> list[int]:
    """Parse ``22,80,443`` / ``80-85`` / ``22,80-82`` into sorted ports.

    Raises ValueError on out-of-range or malformed input.
    """
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, _, end = part.partition("-")
            try:
                lo, hi = int(start), int(end)
            except ValueError as exc:
                raise ValueError(f"invalid port range: {part!r}") from exc
            if lo > hi:
                raise ValueError(f"invalid port range: {part!r} (start > end)")
            for port in range(lo, hi + 1):
                _check_port(port)
                ports.add(port)
        else:
            try:
                port = int(part)
            except ValueError as exc:
                raise ValueError(f"invalid port: {part!r}") from exc
            _check_port(port)
            ports.add(port)
    if not ports:
        raise ValueError("no ports given")
    return sorted(ports)


def _check_port(port: int) -> None:
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")


_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.-]+$")
