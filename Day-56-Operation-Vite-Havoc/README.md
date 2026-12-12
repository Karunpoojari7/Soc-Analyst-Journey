# Day 56 — Operation Vite Havoc
A short defensive SOC lab inspired by reporting on CVE-2026-140097 in exposed Vite development servers.

## Run in Kali WSL
```bash
python3 scripts/analyze_vite_events.py
python3 -m unittest discover -s tests -v
cat output/alerts.json
sha256sum -c evidence/sha256-manifest.txt
```
Python standard library only. Eight synthetic events; no real host inspection, exploit requests, shellcode, malware, downloads or C2 connections. Alerts are heuristics, not proof of compromise.
