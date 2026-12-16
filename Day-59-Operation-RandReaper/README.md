# Day 59 — Operation RandReaper
Defensive lab based on ESET reporting about the Rust-based UEFI wiper RandReaper and activity tracked as Rusty Boots.

## Summary
A construction and device-manufacturing company in Israel with defense-industry ties was targeted in late March 2026. ESET could not attribute the activity to a known APT group. The initial access vector and exact execution method remain unknown.

The installer checks firmware type. The UEFI component is designed to overwrite block devices with random data using RDRAND. The legacy BIOS path attempts to overwrite the primary disk and modify the MBR. The unsigned UEFI component should be blocked by Secure Boot; ESET reported no evidence of a Secure Boot bypass exploit. ESET also identified installer problems discovering the EFI System Partition.

## Run in Termux / Linux
```bash
cd Day-59-Operation-RandReaper
python scripts/analyze_events.py
python -m unittest discover -s tests -p 'test_*.py' -v
sha256sum -c evidence/sha256-manifest.txt
```
Install Python in Termux if needed: `pkg install python`.

## Safety
Synthetic telemetry only. No malware sample, disk writes, EFI access, bootloader modification, raw-device access, or Secure Boot changes.
