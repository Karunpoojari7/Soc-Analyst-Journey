import json
from pathlib import Path
from collections import defaultdict

events = [
    json.loads(line)
    for line in Path("data/github-audit.jsonl").read_text().splitlines()
    if line.strip()
]

token_ips = defaultdict(set)
alerts = []

for event in events:
    if event["event"] == "token_created":
        token_ips[event["token"]].add(event["ip"])

for event in events:
    if event["event"] == "token_used":
        token = event["token"]
        if event["ip"] not in token_ips[token]:
            alerts.append({
                "alert": "Possible Developer Token Misuse",
                "user": event["user"],
                "source_ip": event["ip"],
                "severity": "HIGH"
            })

    if event["event"] == "branch_protection_changed":
        alerts.append({
            "alert": "Unexpected Branch Protection Change",
            "user": event["user"],
            "repository": event["repository"],
            "severity": "HIGH"
        })

    if event["event"] == "workflow_modified":
        alerts.append({
            "alert": "Unexpected CI/CD Workflow Modification",
            "user": event["user"],
            "repository": event["repository"],
            "severity": "HIGH"
        })

print(json.dumps(alerts, indent=4))
print(f"\nTotal alerts: {len(alerts)}")
