"""Tests for network-audit. All network tests use localhost only."""

import json
import socket
import threading

import pytest

from network_audit.checklist import CHECKLIST, generate_checklist
from network_audit.classify import classify_host, classify_port, risky_reason
from network_audit.cli import main
from network_audit.findings import build_findings
from network_audit.reporters import to_csv, to_json, to_markdown
from network_audit.scanner import HostResult, PortResult, scan_host, scan_port
from network_audit.targets import parse_ports, parse_target


# --- helpers: a temporary local TCP server (localhost only) ---


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def banner_server():
    """A listening socket on 127.0.0.1 that sends a banner on connect."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    port = server.getsockname()[1]
    stop = threading.Event()

    def serve():
        server.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                try:
                    conn.sendall(b"SSH-2.0-TestBanner\r\n")
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield port
    stop.set()
    server.close()
    thread.join(timeout=2)


# --- targets ---


def test_parse_single_ip():
    assert parse_target("127.0.0.1") == ["127.0.0.1"]


def test_parse_cidr():
    assert parse_target("127.0.0.0/30") == ["127.0.0.1", "127.0.0.2"]


def test_parse_range():
    assert parse_target("127.0.0.1-127.0.0.3") == [
        "127.0.0.1",
        "127.0.0.2",
        "127.0.0.3",
    ]


def test_parse_invalid_target():
    # Not a valid IP and not a resolvable hostname.
    with pytest.raises(ValueError):
        parse_target("256.256.256.256")
    with pytest.raises(ValueError):
        parse_target("127.0.0.0/33")


def test_parse_cidr_too_large():
    with pytest.raises(ValueError, match="limit"):
        parse_target("10.0.0.0/16")


def test_parse_ports_list():
    assert parse_ports("22,80,443") == [22, 80, 443]


def test_parse_ports_range_and_dedup():
    assert parse_ports("80-82,81,443") == [80, 81, 82, 443]


def test_parse_ports_invalid():
    with pytest.raises(ValueError):
        parse_ports("0")
    with pytest.raises(ValueError):
        parse_ports("99999")
    with pytest.raises(ValueError):
        parse_ports("abc")


# --- classification ---


def test_classify_port_known_and_unknown():
    service, _ = classify_port(22)
    assert service == "ssh"
    service, _ = classify_port(9999)
    assert service == "unknown"


def test_classify_host():
    assert classify_host([80, 443]) == "web"
    assert classify_host([3306]) == "database"
    assert classify_host([9100]) == "printer"
    assert classify_host([22]) == "ssh"
    assert classify_host([3389]) == "remote-desktop"
    assert classify_host([]) == "no-open-ports"
    assert classify_host([9999]) == "unknown"


def test_risky_reason():
    severity, reason = risky_reason(23)
    assert severity == "high"
    assert "Telnet" in reason
    assert risky_reason(80) is None
    assert risky_reason(6379)[0] == "high"


# --- findings ---


def _host(ip, open_ports):
    return HostResult(
        ip=ip,
        ports=[
            PortResult(port=p, service=classify_port(p)[0], state="open")
            for p in open_ports
        ],
        classification=classify_host(open_ports),
    )


def test_build_findings_flags_risky_ports():
    findings = build_findings([_host("127.0.0.1", [22, 23, 80])])
    assert [f.port for f in findings] == [23]
    assert findings[0].severity == "high"


def test_build_findings_sorts_high_first():
    findings = build_findings([_host("127.0.0.1", [21, 23])])
    assert [f.severity for f in findings] == ["high", "medium"]


def test_build_findings_no_open_ports_is_info():
    findings = build_findings([_host("127.0.0.1", [])])
    assert len(findings) == 1
    assert findings[0].severity == "info"


# --- reporters ---


def test_reporters_json_roundtrip():
    results = [_host("127.0.0.1", [22, 80])]
    findings = build_findings(results)
    data = json.loads(to_json(results, findings))
    assert data["summary"]["hosts_scanned"] == 1
    assert data["hosts"][0]["ip"] == "127.0.0.1"
    assert data["hosts"][0]["classification"] == "web"


def test_reporters_csv():
    results = [_host("127.0.0.1", [22])]
    text = to_csv(results, build_findings(results))
    assert text.startswith("ip,hostname,classification,port,service,state,banner")
    assert "127.0.0.1" in text
    assert "ssh" in text


def test_reporters_markdown():
    results = [_host("127.0.0.1", [23])]
    text = to_markdown(results, build_findings(results))
    assert "# Network Audit Report" in text
    assert "127.0.0.1" in text
    assert "HIGH" in text


# --- checklist ---


def test_checklist_contains_all_sections():
    text = generate_checklist(site="Test DC")
    for section in CHECKLIST:
        assert section in text
    assert "Fire Suppression & Detection" in text
    assert "Suppression service tag in date" in text
    assert "Test DC" in text
    assert "does not read live sensors" in text


# --- scanner (localhost only) ---


def test_scan_port_open_and_banner(banner_server):
    result = scan_port("127.0.0.1", banner_server, timeout=1.0)
    assert result.state == "open"
    assert "TestBanner" in result.banner


def test_scan_port_closed():
    closed = _free_port()  # bound then released, so nothing listens
    result = scan_port("127.0.0.1", closed, timeout=0.5)
    assert result.state == "closed"


def test_scan_host_localhost(banner_server):
    closed = _free_port()
    host = scan_host("127.0.0.1", [banner_server, closed], timeout=1.0)
    assert host.ip == "127.0.0.1"
    assert len(host.open_ports) == 1
    assert host.open_ports[0].port == banner_server


# --- CLI ---


def test_cli_checklist(capsys):
    assert main(["--checklist", "--checklist-site", "Test DC"]) == 0
    assert "Fire Suppression & Detection" in capsys.readouterr().out


def test_cli_scan_to_json_file(tmp_path, banner_server):
    out = tmp_path / "report.json"
    rc = main(
        [
            "127.0.0.1",
            "--ports",
            str(banner_server),
            "--timeout",
            "1",
            "--output",
            str(out),
        ]
    )
    assert rc == 0
    data = json.loads(out.read_text())
    assert data["summary"]["hosts_scanned"] == 1
    assert data["summary"]["open_ports"] == 1


def test_cli_missing_target_returns_error():
    assert main([]) == 2
