"""Evacuation checklist: what is missing, expired, or about to expire."""
from datetime import date

# An example list. Each family decides its own.
REQUIRED = ("identity", "insurance", "property", "medical", "financial")


def run_checklist(entries: list, today: date, window: int = 90) -> list:
    """Return (code, line) findings. CHK001 MISSING, CHK002 EXPIRED, CHK003 EXPIRING."""
    findings = []
    present = {e["category"] for e in entries}
    for category in REQUIRED:
        if category not in present:
            findings.append(("CHK001", f"CHK001 MISSING {category}"))
    dated = [e for e in entries if e.get("expires")]
    for e in sorted(dated, key=lambda e: (e["expires"], e["name"])):
        days = (date.fromisoformat(e["expires"]) - today).days
        if days < 0:
            findings.append(("CHK002", f"CHK002 EXPIRED {e['category']} {e['name']} (expired {e['expires']}, {-days} days ago)"))
        elif days <= window:
            findings.append(("CHK003", f"CHK003 EXPIRING {e['category']} {e['name']} (expires {e['expires']}, in {days} days)"))
    return findings
