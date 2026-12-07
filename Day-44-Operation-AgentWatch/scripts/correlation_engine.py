import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

INPUT = Path("output/detection_alerts.json")
OUTPUT = Path("output/correlated_incidents.json")


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def main():
    alerts = json.loads(INPUT.read_text(encoding="utf-8"))

    groups = defaultdict(list)

    for alert in alerts:
        key = (alert["source_ip"], alert["identity"])
        groups[key].append(alert)

    incidents = []

    for (source_ip, identity), events in groups.items():
        events.sort(key=lambda item: parse_time(item["timestamp"]))

        first_seen = parse_time(events[0]["timestamp"])
        last_seen = parse_time(events[-1]["timestamp"])
        duration = int((last_seen - first_seen).total_seconds() / 60)

        rules = sorted({event["rule_id"] for event in events})

        critical_events = [
            event for event in events
            if event["severity"] == "CRITICAL"
        ]

        severity = (
            "CRITICAL" if critical_events
            else "HIGH" if any(e["severity"] == "HIGH" for e in events)
            else "MEDIUM"
        )

        incidents.append({
            "incident_id": f"AGW-{len(incidents) + 1:03d}",
            "identity": identity,
            "source_ip": source_ip,
            "severity": severity,
            "first_seen": events[0]["timestamp"],
            "last_seen": events[-1]["timestamp"],
            "duration_minutes": duration,
            "alert_count": len(events),
            "detection_rules": rules,
            "timeline": events,
            "assessment": (
                "Correlated suspicious activity requiring investigation. "
                "Synthetic telemetry does not establish a real compromise."
            ),
            "dataset": "synthetic"
        })

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(incidents, indent=2), encoding="utf-8")

    print(f"[+] Alerts processed: {len(alerts)}")
    print(f"[+] Correlated incidents: {len(incidents)}")

    for incident in incidents:
        print(
            f"[{incident['severity']}] {incident['incident_id']} | "
            f"{incident['identity']} | {incident['source_ip']} | "
            f"{incident['alert_count']} alerts"
        )

    print(f"[+] Saved: {OUTPUT}")


if __name__ == "__main__":
    main()
