import json
from collections import Counter
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
INPUT = BASE / "data/raw/usb_events.jsonl"
OUTPUT = BASE / "output/usb_alerts.json"

# This is a lab allow-list, not a universal trust list.
APPROVED_IDS = {("0781", "5567"), ("0781", "5591")}

def load_events():
    with INPUT.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]

def detect(events):
    alerts = []
    add_counts = Counter()
    remove_counts = Counter()

    for event in events:
        if event.get("action") == "device_add":
            add_counts[event.get("port", "unknown")] += 1
        elif event.get("action") == "device_remove":
            remove_counts[event.get("port", "unknown")] += 1

        device_id = (
            event.get("vendor_id", "").lower(),
            event.get("product_id", "").lower()
        )

        if event.get("action") == "device_add" and device_id not in APPROVED_IDS:
            alerts.append({
                "rule_id": "USB-001",
                "severity": "MEDIUM",
                "event_id": event.get("event_id"),
                "reason": "USB device ID is not in the lab allow-list",
                "port": event.get("port")
            })

        interface = event.get("interface_class")
        driver = event.get("driver")

        if interface == "mass_storage" and driver not in {"usb-storage", "uas"}:
            alerts.append({
                "rule_id": "USB-002",
                "severity": "HIGH",
                "event_id": event.get("event_id"),
                "reason": "Mass-storage interface has an unexpected driver",
                "port": event.get("port")
            })

        if interface == "composite" and driver == "unknown":
            alerts.append({
                "rule_id": "USB-003",
                "severity": "MEDIUM",
                "event_id": event.get("event_id"),
                "reason": "Composite USB device has an unidentified driver",
                "port": event.get("port")
            })

    for port in sorted(set(add_counts) | set(remove_counts)):
        total = add_counts[port] + remove_counts[port]
        if total >= 4:
            alerts.append({
                "rule_id": "USB-004",
                "severity": "MEDIUM",
                "event_id": None,
                "reason": "Repeated USB connection activity observed on one port",
                "port": port,
                "add_events": add_counts[port],
                "remove_events": remove_counts[port]
            })

    return alerts

def main():
    events = load_events()
    alerts = detect(events)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps({
        "events_analyzed": len(events),
        "alerts_generated": len(alerts),
        "alerts": alerts
    }, indent=2), encoding="utf-8")

    print(f"Events analyzed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")
    for alert in alerts:
        print(
            f"[{alert['severity']}] {alert['rule_id']}: "
            f"{alert['reason']} (port {alert.get('port')})"
        )
    print(f"Saved: {OUTPUT}")

if __name__ == "__main__":
    main()
