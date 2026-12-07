import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(".")
EVIDENCE = ROOT / "evidence"
EVIDENCE.mkdir(exist_ok=True)

FILES = [
    ROOT / "data/raw/authentication.jsonl",
    ROOT / "data/raw/agent_activity.jsonl",
    ROOT / "output/detection_alerts.json",
    ROOT / "output/correlated_incidents.json",
]


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            digest.update(chunk)

    return digest.hexdigest()


def main():
    manifest = []

    for path in FILES:
        if not path.is_file():
            raise FileNotFoundError(f"Missing evidence file: {path}")

        manifest.append({
            "file": str(path),
            "sha256": sha256_file(path),
            "size_bytes": path.stat().st_size
        })

    result = {
        "case": "DAY-44-AGENTWATCH",
        "dataset": "synthetic",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "algorithm": "SHA-256",
        "files": manifest
    }

    destination = EVIDENCE / "evidence_manifest.json"
    destination.write_text(json.dumps(result, indent=2), encoding="utf-8")

    print(f"[+] Hashed files: {len(manifest)}")
    print(f"[+] Manifest: {destination}")

    for item in manifest:
        print(f"{item['sha256']}  {item['file']}")


if __name__ == "__main__":
    main()
