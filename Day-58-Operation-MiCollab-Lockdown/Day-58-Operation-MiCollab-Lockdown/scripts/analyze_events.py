#!/usr/bin/env python3
"""Analyze fabricated MiCollab-related SOC telemetry."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = {
    "AUTH_FAILURE_BURST": ("Repeated authentication failures", "MEDIUM"),
    "UNTRUSTED_AWV_ACCESS": ("AWV access from an untrusted source", "MEDIUM"),
    "FILE_UPLOAD_INDICATOR": ("File upload recorded on collaboration service", "HIGH"),
    "COMMAND_EXECUTION_INDICATOR": ("Command-execution indicator in audit telemetry", "HIGH"),
    "SENSITIVE_DATA_ACCESS": ("Sensitive-data access recorded", "MEDIUM"),
}

def analyze(events):
    alerts = []
    for e in events:
        matches = []
        if e.get("event_type") == "auth_failure" and e.get("failure_count", 0) >= 5:
            matches.append("AUTH_FAILURE_BURST")
        if e.get("component") == "AWV" and e.get("source_trust") == "untrusted":
            matches.append("UNTRUSTED_AWV_ACCESS")
        if e.get("event_type") == "file_upload":
            matches.append("FILE_UPLOAD_INDICATOR")
        if e.get("event_type") == "process_audit" and e.get("command_indicator") is True:
            matches.append("COMMAND_EXECUTION_INDICATOR")
        if e.get("event_type") == "sensitive_access":
            matches.append("SENSITIVE_DATA_ACCESS")
        for rule in matches:
            description, severity = RULES[rule]
            alerts.append({
                "event_id": e["event_id"], "timestamp": e["timestamp"],
                "severity": severity, "rule_id": rule,
                "description": description,
                "source_ip": e.get("source_ip", "not-recorded"),
                "asset": e.get("asset", "not-recorded"),
                "disposition": "REVIEW_AND_CORRELATE"
            })
    return alerts

def main():
    events = json.loads((ROOT/"data/synthetic_events.json").read_text())
    alerts = analyze(events)
    (ROOT/"output/alerts.json").write_text(json.dumps(alerts, indent=2)+"\n")
    print(f"Events analyzed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")

if __name__ == "__main__":
    main()
