import json
from pathlib import Path

OUTPUT = Path(__file__).resolve().parents[1] / "data/raw/usb_events.jsonl"

events = [
    {
        "event_id": "USB-001",
        "timestamp": "2026-12-01T10:00:00Z",
        "action": "device_add",
        "device": "SanDisk Cruzer Blade",
        "vendor_id": "0781",
        "product_id": "5567",
        "interface_class": "mass_storage",
        "driver": "usb-storage",
        "port": "1-10",
        "source": "synthetic"
    },
    {
        "event_id": "USB-002",
        "timestamp": "2026-12-01T10:00:05Z",
        "action": "device_remove",
        "device": "SanDisk Cruzer Blade",
        "vendor_id": "0781",
        "product_id": "5567",
        "interface_class": "mass_storage",
        "driver": "usb-storage",
        "port": "1-10",
        "source": "synthetic"
    },
    {
        "event_id": "USB-003",
        "timestamp": "2026-12-01T10:00:10Z",
        "action": "device_add",
        "device": "Unknown USB Storage",
        "vendor_id": "9999",
        "product_id": "0001",
        "interface_class": "mass_storage",
        "driver": "usb-storage",
        "port": "1-10",
        "source": "synthetic"
    },
    {
        "event_id": "USB-004",
        "timestamp": "2026-12-01T10:00:15Z",
        "action": "device_add",
        "device": "Composite USB Device",
        "vendor_id": "1234",
        "product_id": "abcd",
        "interface_class": "composite",
        "driver": "unknown",
        "port": "2-3",
        "source": "synthetic"
    },
    {
        "event_id": "USB-005",
        "timestamp": "2026-12-01T10:00:20Z",
        "action": "device_remove",
        "device": "Unknown USB Storage",
        "vendor_id": "9999",
        "product_id": "0001",
        "interface_class": "mass_storage",
        "driver": "usb-storage",
        "port": "1-10",
        "source": "synthetic"
    },
    {
        "event_id": "USB-006",
        "timestamp": "2026-12-01T10:00:25Z",
        "action": "device_add",
        "device": "Unknown USB Storage",
        "vendor_id": "9999",
        "product_id": "0001",
        "interface_class": "mass_storage",
        "driver": "usb-storage",
        "port": "1-10",
        "source": "synthetic"
    }
]

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
with OUTPUT.open("w", encoding="utf-8") as f:
    for event in events:
        f.write(json.dumps(event) + "\n")

print(f"Generated {len(events)} synthetic events: {OUTPUT}")
