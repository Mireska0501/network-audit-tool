"""Port / host classification and risky-port rules."""

from __future__ import annotations

# Port -> (service name, description)
COMMON_PORTS: dict[int, tuple[str, str]] = {
    21: ("ftp", "FTP — file transfer, credentials in cleartext"),
    22: ("ssh", "SSH — secure shell"),
    23: ("telnet", "Telnet — cleartext remote login"),
    25: ("smtp", "SMTP — mail transfer"),
    53: ("dns", "DNS"),
    80: ("http", "HTTP — web"),
    110: ("pop3", "POP3 — mail retrieval"),
    111: ("rpcbind", "RPC portmapper"),
    135: ("msrpc", "Microsoft RPC"),
    139: ("netbios", "NetBIOS session service"),
    143: ("imap", "IMAP — mail retrieval"),
    443: ("https", "HTTPS — web (TLS)"),
    445: ("smb", "SMB — Windows file sharing"),
    993: ("imaps", "IMAP over TLS"),
    995: ("pop3s", "POP3 over TLS"),
    1433: ("mssql", "Microsoft SQL Server"),
    1723: ("pptp", "PPTP VPN"),
    3306: ("mysql", "MySQL / MariaDB"),
    3389: ("rdp", "Remote Desktop Protocol"),
    5432: ("postgresql", "PostgreSQL"),
    5900: ("vnc", "VNC — remote desktop"),
    6379: ("redis", "Redis — in-memory store"),
    8080: ("http-alt", "HTTP alternate — web / proxy"),
    8443: ("https-alt", "HTTPS alternate — web (TLS)"),
    9100: ("jetdirect", "HP JetDirect — printer"),
    631: ("ipp", "IPP — printer"),
    515: ("printer", "LPD — printer"),
    11211: ("memcached", "Memcached"),
    27017: ("mongodb", "MongoDB"),
}

# Port -> (severity, reason). Only ports that should never be
# exposed beyond a trusted LAN / management network are listed.
RISKY_PORTS: dict[int, tuple[str, str]] = {
    21: ("medium", "FTP sends credentials in cleartext; prefer SFTP/FTPS"),
    23: ("high", "Telnet sends credentials in cleartext; disable it"),
    111: ("medium", "RPC portmapper exposed; restrict to trusted hosts"),
    135: ("medium", "Microsoft RPC exposed; restrict to trusted hosts"),
    139: ("medium", "NetBIOS exposed; restrict to trusted hosts"),
    445: ("high", "SMB exposed — ransomware / lateral-movement risk"),
    1433: ("medium", "SQL Server exposed; restrict to application hosts"),
    3306: ("medium", "MySQL exposed; restrict to application hosts"),
    3389: ("high", "RDP exposed — brute-force / vulnerability risk"),
    5432: ("medium", "PostgreSQL exposed; restrict to application hosts"),
    5900: ("high", "VNC exposed — often weak or no authentication"),
    6379: ("high", "Redis exposed — often unauthenticated, data loss risk"),
    11211: ("medium", "Memcached exposed; restrict to application hosts"),
    27017: ("high", "MongoDB exposed — often unauthenticated"),
}


def classify_port(port: int) -> tuple[str, str]:
    """Return (service, description) for a port; unknown if unlisted."""
    return COMMON_PORTS.get(port, ("unknown", "Unknown service"))


def is_risky(port: int) -> bool:
    return port in RISKY_PORTS


def risky_reason(port: int) -> tuple[str, str] | None:
    """Return (severity, reason) for a risky port, else None."""
    return RISKY_PORTS.get(port)


def classify_host(open_ports: list[int]) -> str:
    """Best-guess host role from its open ports."""
    ports = set(open_ports)
    if not ports:
        return "no-open-ports"
    if ports & {3306, 5432, 1433, 27017, 6379}:
        return "database"
    if ports & {80, 443, 8080, 8443}:
        return "web"
    if ports & {9100, 631, 515}:
        return "printer"
    if ports & {3389, 5900}:
        return "remote-desktop"
    if ports & {445, 139}:
        return "file-sharing"
    if 22 in ports:
        return "ssh"
    if 25 in ports or 110 in ports or 143 in ports:
        return "mail"
    if 53 in ports:
        return "dns"
    return "unknown"
