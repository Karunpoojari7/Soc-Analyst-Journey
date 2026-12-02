import json
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
INPUT = BASE / "data/raw/android_security_events.jsonl"
OUTPUT = BASE / "output/tzrat_detection_alerts.json"

RULES = {
    "accessibility_service_enabled": {
        "rule_id": "TZR-001",
        "severity": "HIGH",
        "reason": "Untrusted Accessibility service enabled"
    },
    "wireless_debugging_enabled": {
        "rule_id": "TZR-002",
        "severity": "HIGH",
        "reason": "Wireless debugging enabled by an unknown initiator"
    },
    "adb_pairing": {
        "rule_id": "TZR-003",
        "severity": "HIGH",
        "reason": "ADB pairing with an untrusted peer"
    },
    "adb_listener": {
        "rule_id": "TZR-004",
        "severity": "MEDIUM",
        "reason": "Unexpected ADB listener detected"
    },
    "screen_stream_process": {
        "rule_id": "TZR-005",
        "severity": "HIGH",
        "reason": "Screen streaming process started by an unknown initiator"
    },
    "uninstall_interference": {
        "rule_id": "TZR-006",
        "severity": "HIGH",
        "reason": "Application uninstall interference observed"
    }
}


def load_events():
    with INPUT.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def detect(events):
    alerts = []

    for event in events:
        event_type = event.get("event_type")
        rule = RULES.get(event_type)

        if not rule:
            continue

        suspicious = False

        if event_type == "accessibility_service_enabled":
            suspicious = event.get("package_trusted") is False

        elif event_type == "wireless_debugging_enabled":
            suspicious = event.get("initiator") == "unknown"

        elif event_type == "adb_pairing":
            suspicious = event.get("peer_trusted") is False

        elif event_type == "adb_listener":
            suspicious = (
                event.get("port") == 5555
                and event.get("initiator") == "unknown"
            )

        elif event_type == "screen_stream_process":
            suspicious = (
                event.get("process", "").lower() == "scrcpy"
                and event.get("initiator") == "unknown"
            )

        elif event_type == "uninstall_interference":
            suspicious = True

        if suspicious:
            alerts.append({
                "rule_id": rule["rule_id"],
                "severity": rule["severity"],
                "event_id": event.get("event_id"),
                "timestamp": event.get("timestamp"),
                "device_id": event.get("device_id"),
                "event_type": event_type,
                "reason": rule["reason"],
                "evidence_source": event.get("source", "unknown")
            })

    return alerts


def main():
    events = load_events()
    alerts = detect(events)

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    result = {
        "events_analyzed": len(events),
        "alerts_generated": len(alerts),
        "alerts": alerts
    }

    OUTPUT.write_text(json.dumps(result, indent=2), encoding="utf-8")

    print("===== TZRAT BEHAVIOUR DETECTION =====")
    print(f"Events analyzed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")

    for alert in alerts:
        print(
            f"[{alert['severity']}] {alert['rule_id']} | "
            f"{alert['event_type']} | {alert['reason']}"
        )

    print(f"Results saved: {OUTPUT}")


if __name__ == "__main__":
    main()
