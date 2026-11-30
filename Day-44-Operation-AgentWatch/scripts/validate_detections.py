import json
from pathlib import Path

ALERTS = Path("output/detection_alerts.json")
REQUIRED_FIELDS = {
    "rule_id", "severity", "title", "timestamp",
    "source_ip", "identity", "evidence",
    "explanation", "dataset"
}

VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def main():
    alerts = json.loads(ALERTS.read_text(encoding="utf-8"))

    errors = []

    for index, alert in enumerate(alerts, 1):
        missing = REQUIRED_FIELDS - alert.keys()

        if missing:
            errors.append(f"Alert {index}: missing {sorted(missing)}")

        if alert.get("severity") not in VALID_SEVERITIES:
            errors.append(f"Alert {index}: invalid severity")

        if alert.get("dataset") != "synthetic":
            errors.append(f"Alert {index}: dataset label missing")

        if not alert.get("explanation"):
            errors.append(f"Alert {index}: missing explanation")

    print(f"Alerts reviewed: {len(alerts)}")

    if errors:
        print("VALIDATION FAILED")
        for error in errors:
            print(f" - {error}")
        raise SystemExit(1)

    print("VALIDATION PASSED")
    print("All alerts contain required evidence and explanations.")


if __name__ == "__main__":
    main()
