# Day 54 — Operation Ivanti Aftershock

A short defensive SOC lab based on reported exploitation attempts against Ivanti ITSM after disclosure of CVE-2026-126124.

## Run in Kali WSL
```bash
python3 scripts/analyze_itsm_events.py
python3 -m unittest discover -s tests -v
cat output/alerts.json
sha256sum -c evidence/sha256-manifest.txt
```
Python standard library only. The lab analyzes eight synthetic events for deserialization indicators, unauthenticated POST patterns, suspicious ITSM child processes, unknown outbound HTTP, and patch status.

Offline JSON only: no live Ivanti system, exploit payload, deserialization gadget, shell command, or network request. Alerts are heuristic and do not prove exploitation or identify a CVE.
