import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
INPUT = BASE / "output/tzrat_detection_alerts.json"
OUTPUT = BASE / "output/correlated_incidents.json"

WINDOW_SECONDS = 600
MINIMUM_ALERTS = 3


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def correlate(alerts):
    grouped = defaultdict(list)

    for alert in alerts:
        grouped[alert["device_id"]].append(alert)

    incidents = []

    for device_id, items in grouped.items():
        items.sort(key=lambda item: parse_time(item["timestamp"]))

        for start in range(len(items)):
            window = [items[start]]

            for candidate in items[start + 1:]:
                elapsed = (
                    parse_time(candidate["timestamp"])
                    - parse_time(items[start]["timestamp"])
                ).total_seconds()

                if elapsed <= WINDOW_SECONDS:
                    window.append(candidate)
                else:
                    break

            if len(window) >= MINIMUM_ALERTS:
                incidents.append({
                    "incident_id": f"TZR-{device_id}-{start + 1:03d}",
                    "device_id": device_id,
                    "severity": "HIGH",
                    "alert_count": len(window),
                    "start_time": window[0]["timestamp"],
                    "end_time": window[-1]["timestamp"],
                    "rule_ids": sorted({
                        item["rule_id"] for item in window
                    }),
                    "event_ids": [
                        item["event_id"] for item in window
                    ],
                    "assessment": (
                        "Multiple suspicious Android behaviours "
                        "correlated. Requires analyst investigation."
                    )
                })
                break

    return incidents


def main():
    data = json.loads(INPUT.read_text(encoding="utf-8"))
    incidents = correlate(data["alerts"])

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(
        json.dumps({
            "incidents_generated": len(incidents),
            "incidents": incidents
        }, indent=2),
        encoding="utf-8"
    )

    print("===== INCIDENT CORRELATION =====")
    print(f"Incidents generated: {len(incidents)}")

    for incident in incidents:
        print(
            f"{incident['incident_id']} | "
            f"{incident['severity']} | "
            f"{incident['alert_count']} alerts"
        )

    print(f"Results saved: {OUTPUT}")


if __name__ == "__main__":
    main()
