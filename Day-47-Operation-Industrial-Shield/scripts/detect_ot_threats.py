import json
from pathlib import Path

INPUT = Path("data/raw/ot_events.jsonl")
OUTPUT = Path("output/ot_detection_alerts.json")

def detect_event(event):
    alerts = []
    event_type = event.get("event_type")

    if event_type == "remote_connection" and event.get("approved") is False:
        alerts.append(("OT-001", "HIGH", "Unapproved remote connection to OT asset"))

    if event_type == "engineering_login" and event.get("maintenance_window") is False:
        alerts.append(("OT-002", "HIGH", "Engineering login outside maintenance window"))

    if event_type == "plc_project_change" and event.get("change_authorized") is False:
        alerts.append(("OT-003", "CRITICAL", "Unauthorized PLC project logic change"))

    if event_type == "hmi_value_change" and event.get("change_authorized") is False:
        alerts.append(("OT-004", "HIGH", "Unauthorized HMI value change"))

    return [
        {
            "rule_id": rule_id,
            "severity": severity,
            "description": description,
            "event_id": event["event_id"],
            "asset_id": event["asset_id"],
            "timestamp": event["timestamp"],
            "synthetic": True
        }
        for rule_id, severity, description in alerts
    ]

def run_detection(events):
    return [alert for event in events for alert in detect_event(event)]

def main():
    events = [
        json.loads(line)
        for line in INPUT.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    alerts = run_detection(events)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps({
        "event_count": len(events),
        "alert_count": len(alerts),
        "alerts": alerts,
        "synthetic": True
    }, indent=2), encoding="utf-8")

    print(f"Events analyzed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")
    for alert in alerts:
        print(f'{alert["rule_id"]} | {alert["severity"]} | {alert["event_id"]}')

if __name__ == "__main__":
    main()
