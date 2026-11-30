import json
from collections import Counter
from pathlib import Path

RAW = Path("data/raw")
OUTPUT = Path("output")
OUTPUT.mkdir(parents=True, exist_ok=True)

AUTH_FILE = RAW / "authentication.jsonl"
AGENT_FILE = RAW / "agent_activity.jsonl"


def load_jsonl(path):
    if not path.exists():
        raise FileNotFoundError(
            f"Missing {path}. Run scripts/generate_logs.py first."
        )

    with path.open(encoding="utf-8") as file:
        return [json.loads(line) for line in file if line.strip()]


def alert(rule_id, severity, title, event, explanation):
    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "timestamp": event["timestamp"],
        "source_ip": event["source_ip"],
        "identity": event.get("user", event.get("agent")),
        "evidence": event,
        "explanation": explanation,
        "dataset": "synthetic"
    }


def main():
    auth_events = load_jsonl(AUTH_FILE)
    agent_events = load_jsonl(AGENT_FILE)

    alerts = []

    # AGW-001: Multiple failed authentication attempts from one IP.
    failures = Counter(
        event["source_ip"]
        for event in auth_events
        if event["event"] == "login_failure"
    )

    for ip, count in failures.items():
        if count >= 2:
            event = next(
                e for e in auth_events
                if e["source_ip"] == ip
                and e["event"] == "login_failure"
            )
            alerts.append(alert(
                "AGW-001", "MEDIUM",
                "Repeated authentication failures",
                event,
                f"{count} failed authentication attempts observed from {ip}."
            ))

    # AGW-002: Successful authentication without MFA.
    for event in auth_events:
        if event["event"] == "login_success" and not event["mfa"]:
            alerts.append(alert(
                "AGW-002", "HIGH",
                "Successful authentication without MFA",
                event,
                "A successful login occurred without MFA verification."
            ))

    # AGW-003: Agent reconnaissance.
    reconnaissance = {"list_users", "enumerate_roles"}

    for event in agent_events:
        if event["action"] in reconnaissance:
            alerts.append(alert(
                "AGW-003", "HIGH",
                "AI agent reconnaissance activity",
                event,
                f"Agent performed potentially sensitive action: {event['action']}."
            ))

    # AGW-004: Privileged Kubernetes pod creation.
    for event in agent_events:
        if event["action"] == "create_privileged_pod":
            alerts.append(alert(
                "AGW-004", "CRITICAL",
                "Privileged Kubernetes pod creation",
                event,
                "Agent successfully created a privileged pod in the Kubernetes environment."
            ))

    # AGW-005: CI/CD secrets access.
    for event in agent_events:
        if event["action"] == "read_ci_secrets":
            alerts.append(alert(
                "AGW-005", "CRITICAL",
                "CI/CD secrets access",
                event,
                "Agent accessed sensitive CI/CD secrets."
            ))

    alerts.sort(key=lambda item: item["timestamp"])

    output_file = OUTPUT / "detection_alerts.json"
    output_file.write_text(
        json.dumps(alerts, indent=2),
        encoding="utf-8"
    )

    print(f"[+] Authentication events: {len(auth_events)}")
    print(f"[+] AI agent events: {len(agent_events)}")
    print(f"[+] Detection alerts: {len(alerts)}")

    for item in alerts:
        print(
            f"[{item['severity']}] {item['rule_id']} - "
            f"{item['title']} | {item['source_ip']}"
        )

    print(f"[+] Results saved to {output_file}")


if __name__ == "__main__":
    main()
