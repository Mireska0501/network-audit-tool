# Network Audit Tool

A small Python CLI for auditing a small network or data centre you own
or are authorised to audit. It does a TCP connect scan of common ports,
grabs banners, classifies hosts, flags risky open ports, and writes a
JSON / CSV / Markdown report. It also prints a data-centre audit
checklist (power, cooling, fire suppression / detection, cabling,
access control) for a physical walk-through.

Standard library only — no runtime dependencies, so it runs anywhere
Python 3.9+ runs.

## What it does

- Parses a target as a single IP / hostname, a CIDR block
  (`127.0.0.0/30`), or an IP range (`127.0.0.1-127.0.0.5`).
  CIDR / range expansion is capped at 256 hosts.
- TCP connect scan (no raw packets, no SYN scan, no exploits) with a
  configurable timeout, in parallel.
- Banner grab: reads what a service sends on connect (up to 512 bytes).
  It sends nothing.
- Reverse-DNS lookup for each host.
- Host classification from open ports: `web`, `database`, `ssh`,
  `printer`, `remote-desktop`, `file-sharing`, `mail`, `dns`,
  `unknown`, `no-open-ports`.
- Risky-port findings with severity (see below).
- Reports in JSON, CSV, and Markdown.
- `--checklist`: a printable data-centre audit checklist template.

## Install

```bash
git clone https://github.com/Mireska0501/network-audit-tool.git
cd network-audit-tool
python3 -m venv .venv
source .venv/bin/activate
# No runtime dependencies to install. For tests only:
pip install -r requirements.txt   # pytest
```

Or install the command (editable):

```bash
pip install -e .
network-audit 127.0.0.1 --ports 22,80,443
```

## Usage

```bash
# Scan localhost, print a Markdown report
python -m network_audit 127.0.0.1 --ports 22,80,443 --timeout 0.5

# Scan a CIDR with the default common-port set, save JSON
python -m network_audit 127.0.0.0/30 --output report.json

# Scan a range, save CSV
python -m network_audit 127.0.0.1-127.0.0.3 --ports 22,80,443,3306 --output report.csv

# Data-centre audit checklist (no scan)
python -m network_audit --checklist --checklist-site "Example DC"
python -m network_audit --checklist --checklist-output checklist.md
```

Options: `--ports` accepts lists (`22,80,443`) and ranges (`80-85`);
`--format json|csv|md` (default: inferred from `--output`, else `md`);
`--timeout` in seconds (default `0.5`).

## Example output

Real output from this machine, scanning localhost (nothing was
listening on those ports, so the report is honest about that):

```bash
$ python -m network_audit 127.0.0.1 --ports 22,80,443 --timeout 0.5
```

```markdown
# Network Audit Report

Generated: 2026-12-21T06:48:21.499073+00:00 (UTC)

## Summary

- Hosts scanned: 1
- Hosts with open ports: 0
- Open ports: 0
- Findings — high: 0, medium: 0, low: 0, info: 1

## Hosts

| IP | Hostname | Classification | Open ports |
| --- | --- | --- | --- |
| 127.0.0.1 | localhost | no-open-ports | — |

## Findings

- **[INFO]** 127.0.0.1 — No open ports in scanned set: No ports in the scanned set responded.
```

With a local test server listening on localhost, the banner is
captured (the port number below is ephemeral — yours will differ):

```bash
$ python -m network_audit 127.0.0.1 --ports 46867 --timeout 0.5 --output report.json
```

```json
{
  "generated_at": "2026-12-21T06:48:18.131583+00:00",
  "tool": "network-audit",
  "summary": {
    "hosts_scanned": 1,
    "hosts_with_open_ports": 1,
    "open_ports": 1,
    "findings": { "high": 0, "medium": 0, "low": 0, "info": 0 }
  },
  "hosts": [
    {
      "ip": "127.0.0.1",
      "hostname": "localhost",
      "classification": "unknown",
      "ports": [
        {
          "port": 46867,
          "service": "unknown",
          "state": "open",
          "banner": "SSH-2.0-OpenSSH_9.6"
        }
      ]
    }
  ],
  "findings": []
}
```

Checklist output (first section):

```markdown
# Data-Centre Audit Checklist

- Site: Example DC
- Date: 2026-12-21
- Auditor: —

> Template only. Tick items during a physical walk-through. This checklist does not read live sensors, alarm panels, or building systems — record what you observe on site.

## Power & UPS

| Done | Item | Notes |
| --- | --- | --- |
| [ ] | UPS load within rated capacity | Record load %; flag above 80% |
| [ ] | UPS batteries within service life | Check install / replacement date |
```

## Ports scanned by default

| Port | Service | Port | Service |
| --- | --- | --- | --- |
| 21 | FTP | 1433 | Microsoft SQL Server |
| 22 | SSH | 3306 | MySQL / MariaDB |
| 23 | Telnet | 3389 | RDP |
| 25 | SMTP | 5432 | PostgreSQL |
| 53 | DNS | 5900 | VNC |
| 80 | HTTP | 6379 | Redis |
| 110 | POP3 | 8080 | HTTP alternate |
| 139 | NetBIOS | 8443 | HTTPS alternate |
| 143 | IMAP | 9100 | HP JetDirect (printer) |
| 443 | HTTPS | 631 | IPP (printer) |
| 445 | SMB | 27017 | MongoDB |
| 993 / 995 | IMAPS / POP3S | 11211 | Memcached |

Use `--ports` to scan any other port.

## Severity rules

A finding is raised for each **risky open port**:

| Severity | Ports | Reason |
| --- | --- | --- |
| High | 23 Telnet, 445 SMB, 3389 RDP, 5900 VNC, 6379 Redis, 27017 MongoDB | Cleartext credentials, or services that are commonly unauthenticated / abused for lateral movement |
| Medium | 21 FTP, 111 RPC, 135 MS-RPC, 139 NetBIOS, 1433 MSSQL, 3306 MySQL, 5432 PostgreSQL, 11211 Memcached | Should be restricted to trusted / application hosts, not exposed broadly |
| Info | — | No open ports in the scanned set |

These are heuristics for triage, not a vulnerability assessment.
A port being open is not proof it is exploitable, and a closed port
in this scan only means it did not respond in the scanned set.

## Data-centre checklist

Six sections: Power & UPS, Cooling & Environment, Fire Suppression &
Detection, Cabling & Racks, Access Control & Physical Security,
Network & Documentation. It is a template for a human walk-through —
it does **not** read live sensors, alarm panels, or building systems,
and no item claims live data. That reflects the author's background
in data-centre fire-suppression / detection audit work: the checklist
records what the auditor observes on site (detector coverage, panel
faults, suppression service tags, manual release stations).

## Project structure

```
src/network_audit/
  __init__.py      public exports
  __main__.py      python -m network_audit entry point
  cli.py           argparse CLI, --checklist mode, report writing
  targets.py       CIDR / range / hostname parsing, port parsing
  scanner.py       TCP connect scan, banner grab, reverse DNS
  classify.py      common ports, risky ports, host classification
  findings.py      severity-rated findings from scan results
  reporters.py     JSON / CSV / Markdown reporters
  checklist.py     data-centre audit checklist template
tests/
  test_network_audit.py   24 tests (see below)
```

## Tests

```bash
pip install -r requirements.txt
PYTHONPATH=src python -m pytest -q
# 24 passed
```

Tests cover CIDR / range / port parsing, classification, risky-port
rules, all three reporters, checklist generation, and localhost
scans against a temporary local socket server. No test touches an
external network.

## Ethics — read this before scanning

**Only scan networks you own, or that you are explicitly authorised
to audit.** Unauthorised scanning can be illegal and can be treated
as an attack by the network owner, even if the scan itself is
non-destructive. This tool does a plain TCP connect and reads banners
only; it does not exploit anything — but that does not make an
unauthorised scan acceptable. If in doubt, get written permission
first, and keep the scan narrow (few hosts, common ports, short
timeout).

## Limitations

- TCP connect scan only — no UDP, no OS detection, no service
  fingerprinting beyond the banner a service volunteers.
- Banner grabbing reads only; services that wait for the client to
  speak first (e.g. plain HTTP) return no banner.
- Host classification is a best guess from open ports, not a
  fingerprint.
- Reverse DNS depends on PTR records; many hosts have none.

## Tech stack

Python 3.9+ standard library only (`socket`, `ipaddress`,
`concurrent.futures`, `argparse`, `csv`, `json`). `pytest` for tests.

## License

MIT — see [LICENSE](LICENSE).
