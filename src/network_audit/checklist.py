"""Data-centre audit checklist (template).

This is a paper checklist template for a walk-through audit —
power, cooling, fire suppression / detection, cabling, access
control. It records what a human auditor observed; it does NOT
read live sensors, alarms, or building systems, and no item
here claims live data.
"""

from __future__ import annotations

from datetime import date

# Section -> list of (item, guidance)
CHECKLIST: dict[str, list[tuple[str, str]]] = {
    "Power & UPS": [
        ("UPS load within rated capacity", "Record load %; flag above 80%"),
        ("UPS batteries within service life", "Check install / replacement date"),
        ("Generator test log up to date", "Last test date and run duration"),
        ("PDU / breaker labels match the rack layout", "No unlabelled breakers"),
        ("No daisy-chained power strips in racks", "One PDU per feed where required"),
    ],
    "Cooling & Environment": [
        ("Room temperature within 18–27 °C", "Record reading at intake and exhaust"),
        ("Humidity within 40–60% RH", "Record reading"),
        ("Hot / cold aisle containment intact", "No missing blanking panels"),
        ("CRAC / CRAH units running, no alarms", "Note any alarm codes"),
        ("No water leaks under raised floor", "Check leak-detection panel"),
    ],
    "Fire Suppression & Detection": [
        ("Smoke detectors present and unobstructed", "Check each zone; note dust / covers"),
        ("Heat detectors present in ceiling voids", "Check each zone"),
        ("Fire alarm panel shows no faults", "Record panel status and fault log"),
        ("Suppression system armed and in service", "e.g. clean-agent / CO2 — check pressure and service tag"),
        ("Suppression service tag in date", "Last service date and next due date"),
        ("Manual release / abort stations accessible", "Not blocked by racks or storage"),
        ("Fire-rated penetrations sealed", "Cable / pipe penetrations through walls"),
        ("Portable extinguishers in date and accessible", "Check gauge and service tag"),
    ],
    "Cabling & Racks": [
        ("Cable trays tidy, no cables on the floor", "Note trip / airflow hazards"),
        ("Fibre and copper labelled at both ends", "Sample-check a rack"),
        ("Rack doors close and lock", "Note damaged hinges / locks"),
        ("No loose or damaged power cables", "Check for heat damage / fraying"),
        ("Spare capacity recorded per rack", "U-space and power headroom"),
    ],
    "Access Control & Physical Security": [
        ("Door access log reviewed", "Unusual entries / tailgating noted"),
        ("Only authorised staff have rack keys", "Key-holder list current"),
        ("CCTV covering entrances and aisles", "Note blind spots"),
        ("Visitor log complete for the period", "Escort rules followed"),
        ("No propped-open secure doors", "Check during walk-through"),
    ],
    "Network & Documentation": [
        ("Network diagram matches the live layout", "Note undocumented changes"),
        ("Patch panel records up to date", "Sample-check ports"),
        ("Asset inventory matches racks", "Serials for added / removed kit"),
        ("Incident / change log reviewed", "Open items carried forward"),
    ],
}


def generate_checklist(site: str = "Site", auditor: str = "") -> str:
    """Render the checklist as Markdown."""
    lines = [
        "# Data-Centre Audit Checklist",
        "",
        f"- Site: {site}",
        f"- Date: {date.today().isoformat()}",
        f"- Auditor: {auditor or '—'}",
        "",
        "> Template only. Tick items during a physical walk-through. "
        "This checklist does not read live sensors, alarm panels, or "
        "building systems — record what you observe on site.",
        "",
    ]
    for section, items in CHECKLIST.items():
        lines.append(f"## {section}")
        lines.append("")
        lines.append("| Done | Item | Notes |")
        lines.append("| --- | --- | --- |")
        for item, guidance in items:
            lines.append(f"| [ ] | {item} | {guidance} |")
        lines.append("")
    lines += [
        "## Sign-off",
        "",
        "- Auditor signature: ______________________",
        "- Date: ______________________",
        "",
    ]
    return "\n".join(lines)
