#!/usr/bin/env python3
"""Rule-based SOC skills lab using fictional event data."""
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
RULES = {
    "repeated_failed_logins": ("HIGH", "Repeated authentication failures"),
    "successful_login_after_failures": ("HIGH", "Successful login after repeated failures"),
    "suspicious_powershell": ("HIGH", "Suspicious PowerShell execution indicator"),
    "outbound_connection_anomaly": ("MEDIUM", "Unusual outbound data transfer"),
}
def analyze(events):
    alerts = []
    for event in events:
        rule = RULES.get(event.get("type"))
        if rule:
            severity, title = rule
            alerts.append({"alert_id": f"SF-ALERT-{len(alerts)+1:03d}", "event_id": event.get("id"), "host": event.get("host"), "severity": severity, "title": title, "event": event, "next_step": "Validate context, correlate related events, and document the decision."})
    return alerts
def main():
    events = json.loads((ROOT / "data" / "synthetic_events.json").read_text(encoding="utf-8"))
    alerts = analyze(events)
    out = {"lab":"Day 60 - Operation SkillForge", "events_analysed":len(events), "alerts_generated":len(alerts), "alerts":alerts}
    (ROOT / "output").mkdir(exist_ok=True)
    (ROOT / "output" / "alerts.json").write_text(json.dumps(out, indent=2)+"\n", encoding="utf-8")
    print(f"Events analysed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")
    print("Output: output/alerts.json")
if __name__ == "__main__": main()
