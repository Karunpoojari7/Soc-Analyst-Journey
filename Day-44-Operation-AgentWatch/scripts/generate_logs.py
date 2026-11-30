import json
from pathlib import Path

RAW = Path("data/raw")
RAW.mkdir(parents=True, exist_ok=True)

auth_events = [
    {"timestamp": "2026-11-30T09:00:00Z", "user": "svc-ai-ops-01", "source_ip": "10.10.5.20", "event": "login_success", "mfa": True, "user_agent": "AI-Agent/2.1"},
    {"timestamp": "2026-11-30T09:05:00Z", "user": "svc-ai-ops-01", "source_ip": "10.10.5.20", "event": "login_success", "mfa": True, "user_agent": "AI-Agent/2.1"},
    {"timestamp": "2026-11-30T09:15:00Z", "user": "svc-ai-ops-01", "source_ip": "203.0.113.77", "event": "login_failure", "mfa": False, "user_agent": "python-requests/2.31"},
    {"timestamp": "2026-11-30T09:16:00Z", "user": "svc-ai-ops-01", "source_ip": "203.0.113.77", "event": "login_failure", "mfa": False, "user_agent": "python-requests/2.31"},
    {"timestamp": "2026-11-30T09:17:00Z", "user": "svc-ai-ops-01", "source_ip": "203.0.113.77", "event": "login_success", "mfa": False, "user_agent": "python-requests/2.31"},
    {"timestamp": "2026-11-30T09:19:00Z", "user": "admin-backup", "source_ip": "203.0.113.77", "event": "login_failure", "mfa": False, "user_agent": "python-requests/2.31"},
]

agent_events = [
    {"timestamp": "2026-11-30T09:01:00Z", "agent": "svc-ai-ops-01", "source_ip": "10.10.5.20", "action": "health_check", "resource": "monitoring", "result": "success"},
    {"timestamp": "2026-11-30T09:06:00Z", "agent": "svc-ai-ops-01", "source_ip": "10.10.5.20", "action": "read_metrics", "resource": "cloud-monitoring", "result": "success"},
    {"timestamp": "2026-11-30T09:18:00Z", "agent": "svc-ai-ops-01", "source_ip": "203.0.113.77", "action": "list_users", "resource": "identity-service", "result": "success"},
    {"timestamp": "2026-11-30T09:20:00Z", "agent": "svc-ai-ops-01", "source_ip": "203.0.113.77", "action": "enumerate_roles", "resource": "iam", "result": "success"},
    {"timestamp": "2026-11-30T09:22:00Z", "agent": "svc-ai-ops-01", "source_ip": "203.0.113.77", "action": "create_privileged_pod", "resource": "kubernetes-production", "result": "success"},
    {"timestamp": "2026-11-30T09:24:00Z", "agent": "svc-ai-ops-01", "source_ip": "203.0.113.77", "action": "read_ci_secrets", "resource": "jenkins", "result": "success"},
]

def write_jsonl(filename, events):
    path = RAW / filename
    with path.open("w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")
    print(f"[+] Generated {len(events)} events: {path}")

if __name__ == "__main__":
    write_jsonl("authentication.jsonl", auth_events)
    write_jsonl("agent_activity.jsonl", agent_events)
    print("[+] Synthetic telemetry generation complete.")
