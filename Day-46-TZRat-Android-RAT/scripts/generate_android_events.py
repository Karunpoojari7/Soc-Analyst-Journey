import json
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
OUTPUT = BASE / "data/raw/android_security_events.jsonl"

events = [
    # Normal activity
    {
        "event_id": "AND-001",
        "timestamp": "2026-12-02T08:00:00Z",
        "device_id": "ANDROID-LAB-01",
        "event_type": "app_install",
        "app": "com.example.notes",
        "package_trusted": True,
        "source": "synthetic"
    },
    {
        "event_id": "AND-002",
        "timestamp": "2026-12-02T08:05:00Z",
        "device_id": "ANDROID-LAB-01",
        "event_type": "play_protect_scan",
        "status": "completed",
        "source": "synthetic"
    },
    {
        "event_id": "AND-003",
        "timestamp": "2026-12-02T08:10:00Z",
        "device_id": "ANDROID-LAB-01",
        "event_type": "screen_lock",
        "status": "success",
        "source": "synthetic"
    },

    # Suspicious-looking sequence for defensive testing
    {
        "event_id": "AND-101",
        "timestamp": "2026-12-02T09:00:00Z",
        "device_id": "ANDROID-LAB-02",
        "event_type": "accessibility_service_enabled",
        "service": "com.unknown.remote.service",
        "package_trusted": False,
        "source": "synthetic"
    },
    {
        "event_id": "AND-102",
        "timestamp": "2026-12-02T09:02:00Z",
        "device_id": "ANDROID-LAB-02",
        "event_type": "wireless_debugging_enabled",
        "initiator": "unknown",
        "source": "synthetic"
    },
    {
        "event_id": "AND-103",
        "timestamp": "2026-12-02T09:04:00Z",
        "device_id": "ANDROID-LAB-02",
        "event_type": "adb_pairing",
        "peer": "unknown-device",
        "peer_trusted": False,
        "source": "synthetic"
    },
    {
        "event_id": "AND-104",
        "timestamp": "2026-12-02T09:06:00Z",
        "device_id": "ANDROID-LAB-02",
        "event_type": "adb_listener",
        "port": 5555,
        "initiator": "unknown",
        "source": "synthetic"
    },
    {
        "event_id": "AND-105",
        "timestamp": "2026-12-02T09:08:00Z",
        "device_id": "ANDROID-LAB-02",
        "event_type": "screen_stream_process",
        "process": "scrcpy",
        "initiator": "unknown",
        "source": "synthetic"
    },
    {
        "event_id": "AND-106",
        "timestamp": "2026-12-02T09:10:00Z",
        "device_id": "ANDROID-LAB-02",
        "event_type": "uninstall_interference",
        "package": "com.unknown.remote.service",
        "source": "synthetic"
    }
]

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

with OUTPUT.open("w", encoding="utf-8") as f:
    for event in events:
        f.write(json.dumps(event) + "\n")

print(f"Generated {len(events)} synthetic Android events")
print(f"Output: {OUTPUT}")
