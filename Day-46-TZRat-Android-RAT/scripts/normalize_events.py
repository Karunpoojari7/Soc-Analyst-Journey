import json
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
SOURCE = BASE / "data/raw/android_events.jsonl"
OUTPUT = BASE / "data/normalized/android_events_normalized.jsonl"

def normalize(event):
    return {
        "event_id": str(event.get("event_id", "UNKNOWN")),
        "timestamp": event.get("timestamp"),
        "device_id": event.get("device_id", "UNKNOWN"),
        "event_type": str(event.get("event_type", "unknown")).lower(),
        "app_name": event.get("app_name", "unknown"),
        "package_name": event.get("package_name", "unknown"),
        "peer_name": event.get("peer_name"),
        "status": str(event.get("status", "unknown")).lower(),
        "source": event.get("source", "unknown")
    }

def main():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    count = 0

    with SOURCE.open(encoding="utf-8") as src, \
         OUTPUT.open("w", encoding="utf-8") as dst:
        for line in src:
            if not line.strip():
                continue
            event = normalize(json.loads(line))
            dst.write(json.dumps(event) + "\n")
            count += 1

    print(f"Normalized events: {count}")
    print(f"Saved: {OUTPUT}")

if __name__ == "__main__":
    main()
