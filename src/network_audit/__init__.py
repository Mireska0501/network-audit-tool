"""Network Audit Tool — small-network / data-centre audit CLI.

Standard-library only. Scans only networks you own or are
authorised to audit.
"""

from .classify import COMMON_PORTS, RISKY_PORTS, classify_host, classify_port
from .findings import Finding, build_findings
from .scanner import HostResult, PortResult, scan_host, scan_port
from .targets import parse_ports, parse_target

__all__ = [
    "COMMON_PORTS",
    "RISKY_PORTS",
    "Finding",
    "HostResult",
    "PortResult",
    "build_findings",
    "classify_host",
    "classify_port",
    "parse_ports",
    "parse_target",
    "scan_host",
    "scan_port",
]

__version__ = "0.1.0"
