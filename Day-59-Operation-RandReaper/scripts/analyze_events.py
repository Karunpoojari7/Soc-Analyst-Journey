#!/usr/bin/env python3
"""Rule-based analyzer for fictional RandReaper-related telemetry."""
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
RULES = {
 "unsigned_boot_component_observed": ("HIGH", "Unsigned boot component observed"),
 "efi_boot_file_change_attempt": ("CRITICAL", "Unexpected EFI boot-file change attempt"),
 "secure_boot_state_change": ("CRITICAL", "Secure Boot state changed"),
 "disk_wipe_behavior_indicator": ("CRITICAL", "Potential disk-wipe behaviour"),
 "mbr_modification_attempt": ("HIGH", "Legacy BIOS MBR modification attempt"),
}
def analyze(events):
    alerts = []
    for event in events:
        rule = RULES.get(event.get("event_type"))
        if rule:
            severity, title = rule
            alerts.append({"alert_id": f"RR-ALERT-{len(alerts)+1:03d}", "event_id": event.get("event_id"), "host": event.get("host"), "severity": severity, "title": title, "evidence": event, "recommendation": "Preserve evidence, validate authorised changes, and follow the incident-response plan."})
    return alerts
def main():
    events = json.loads((ROOT/"data/synthetic_events.json").read_text())
    alerts = analyze(events)
    (ROOT/"output").mkdir(exist_ok=True)
    (ROOT/"output/alerts.json").write_text(json.dumps({"case":"Day 59 - Operation RandReaper","input_event_count":len(events),"alert_count":len(alerts),"alerts":alerts}, indent=2)+"\n")
    print(f"Events analysed: {len(events)} | Alerts generated: {len(alerts)}")
if __name__ == "__main__":
    main()
