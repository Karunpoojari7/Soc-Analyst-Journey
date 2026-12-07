import json
from pathlib import Path

OUTPUT = Path("data/raw/ot_events.jsonl")

events = [
    {
        "event_id": "OT-001",
        "timestamp": "2026-12-03T09:00:00Z",
        "event_type": "remote_connection",
        "asset_id": "PLC-WATER-01",
        "source_ip": "198.51.100.25",
        "identity": "unknown",
        "approved": False,
        "synthetic": True
    },
    {
        "event_id": "OT-002",
        "timestamp": "2026-12-03T09:03:00Z",
        "event_type": "engineering_login",
        "asset_id": "ENG-WS-01",
        "source_ip": "198.51.100.25",
        "identity": "unknown",
        "maintenance_window": False,
        "synthetic": True
    },
    {
        "event_id": "OT-003",
        "timestamp": "2026-12-03T09:07:00Z",
        "event_type": "plc_project_change",
        "asset_id": "PLC-WATER-01",
        "action": "logic_modified",
        "change_authorized": False,
        "synthetic": True
    },
    {
        "event_id": "OT-004",
        "timestamp": "2026-12-03T09:10:00Z",
        "event_type": "hmi_value_change",
        "asset_id": "HMI-WATER-01",
        "parameter": "pump_pressure",
        "change_authorized": False,
        "synthetic": True
    },
    {
        "event_id": "OT-005",
        "timestamp": "2026-12-03T10:00:00Z",
        "event_type": "remote_connection",
        "asset_id": "PLC-WATER-02",
        "source_ip": "10.10.5.20",
        "identity": "maintenance_engineer",
        "approved": True,
        "synthetic": True
    },
    {
        "event_id": "OT-006",
        "timestamp": "2026-12-03T10:05:00Z",
        "event_type": "engineering_login",
        "asset_id": "ENG-WS-02",
        "source_ip": "10.10.5.20",
        "identity": "maintenance_engineer",
        "maintenance_window": True,
        "synthetic": True
    },
    {
        "event_id": "OT-007",
        "timestamp": "2026-12-03T10:10:00Z",
        "event_type": "plc_project_change",
        "asset_id": "PLC-WATER-02",
        "action": "logic_modified",
        "change_authorized": True,
        "change_ticket": "CHG-2041",
        "synthetic": True
    },
    {
        "event_id": "OT-008",
        "timestamp": "2026-12-03T10:15:00Z",
        "event_type": "hmi_value_change",
        "asset_id": "HMI-WATER-02",
        "parameter": "pump_pressure",
        "change_authorized": True,
        "change_ticket": "CHG-2041",
        "synthetic": True
    }
]

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

with OUTPUT.open("w", encoding="utf-8") as file:
    for event in events:
        file.write(json.dumps(event) + "\n")

print(f"Generated {len(events)} synthetic OT events: {OUTPUT}")
