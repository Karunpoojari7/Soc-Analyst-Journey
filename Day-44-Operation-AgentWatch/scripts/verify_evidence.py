import hashlib
import json
from pathlib import Path

MANIFEST = Path("evidence/evidence_manifest.json")


def calculate_hash(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            digest.update(chunk)

    return digest.hexdigest()


def main():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    failures = 0

    for item in manifest["files"]:
        path = Path(item["file"])

        if not path.exists():
            print(f"[MISSING] {path}")
            failures += 1
            continue

        actual = calculate_hash(path)

        if actual == item["sha256"]:
            print(f"[PASS] {path}")
        else:
            print(f"[FAIL] {path}")
            failures += 1

    print(f"\nIntegrity failures: {failures}")

    if failures:
        raise SystemExit(1)

    print("Evidence integrity verification passed.")


if __name__ == "__main__":
    main()
