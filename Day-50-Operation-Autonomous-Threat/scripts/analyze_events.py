#!/usr/bin/env python3
"""Analyze synthetic security events for agentic-attack-like behavioral patterns."""
import json
from collections import Counter, defaultdict
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
INPUT = BASE / "data" / "synthetic_events.json"
OUTPUT = BASE / "output" / "alerts.json"

def analyze(events):
    alerts = []
    by_src_type = defaultdict(list)
    for event in events:
        by_src_type[(event.get("src"), event.get("type"))].append(event)

    thresholds = {
        "recon": (5, "RECONNAISSANCE_BURST", "High-volume service discovery"),
        "api_query": (5, "API_ENUMERATION", "Repeated API queries"),
        "account_created": (3, "RAPID_ACCOUNT_CREATION", "Multiple accounts created rapidly"),
        "login_failure": (5, "POSSIBLE_PASSWORD_SPRAY", "Login failures across multiple accounts"),
    }
    for (src, event_type), rows in by_src_type.items():
        if event_type in thresholds:
            minimum, rule, description = thresholds[event_type]
            unique_targets = len({r.get("target") for r in rows})
            if len(rows) >= minimum:
                alerts.append({
                    "rule_id": rule, "severity": "HIGH" if event_type != "recon" else "MEDIUM",
                    "source_ip": src, "event_count": len(rows),
                    "unique_targets": unique_targets, "description": description,
                    "evidence": "Synthetic event-count threshold exceeded"
                })

    for event in events:
        marker = (event.get("user_agent") or "") + " " + (event.get("target") or "")
        if "artex" in marker.lower():
            alerts.append({
                "rule_id": "SUSPICIOUS_AGENT_INDICATOR", "severity": "MEDIUM",
                "source_ip": event.get("src"), "event_count": 1,
                "unique_targets": 1,
                "description": "ARTEX-like string observed in user-agent or account field",
                "evidence": "Indicator requires validation; not proof of malicious activity"
            })
    return alerts

def main():
    events = json.loads(INPUT.read_text(encoding="utf-8"))
    alerts = analyze(events)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps({
        "lab": "Day 50 - Operation Autonomous Threat",
        "input_event_count": len(events),
        "alert_count": len(alerts),
        "alerts": alerts,
        "disclaimer": "Synthetic data only; alerts are leads for analyst validation."
    }, indent=2), encoding="utf-8")
    print(f"Events analyzed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")
    for alert in alerts:
        print(f"[{alert['severity']}] {alert['rule_id']} | {alert['source_ip']}")
    print(f"Saved: {OUTPUT}")

if __name__ == "__main__":
    main()
