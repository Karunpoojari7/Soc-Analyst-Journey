import json
from pathlib import Path

INPUT = Path("output/ot_detection_alerts.json")
OUTPUT = Path("output/correlated_ot_incidents.json")

def correlate(alerts):
    if len(alerts) < 3:
        return []

    return [{
        "incident_id": "OT-INC-047-001",
        "severity": "CRITICAL",
        "alert_count": len(alerts),
        "event_ids": sorted({a["event_id"] for a in alerts}),
        "asset_ids": sorted({a["asset_id"] for a in alerts}),
        "summary": (
            "Multiple suspicious OT events involving remote access, "
            "engineering activity, PLC project modification and HMI changes."
        ),
        "synthetic": True
    }]

def main():
    data = json.loads(INPUT.read_text(encoding="utf-8"))
    incidents = correlate(data["alerts"])

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps({
        "incident_count": len(incidents),
        "incidents": incidents,
        "synthetic": True
    }, indent=2), encoding="utf-8")

    print(f"Correlated incidents: {len(incidents)}")
    for incident in incidents:
        print(
            f'{incident["incident_id"]} | {incident["severity"]} | '
            f'{incident["alert_count"]} alerts'
        )

if __name__ == "__main__":
    main()
