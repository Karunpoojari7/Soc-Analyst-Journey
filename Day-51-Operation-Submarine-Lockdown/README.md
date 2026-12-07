# Day 51 — Operation Submarine Lockdown
A short offline SOC lab inspired by CVE-2026-129817 in retired Apache Submarine.

## Run
```bash
python3 scripts/analyze_api_logs.py
python3 -m unittest discover -s tests -v
cat output/alerts.json
```
Requires Python 3.9+; standard library only.

Detects successful API responses without authentication/authorization, privileged actions without authorization, and repeated 401/403 responses.

Safety: synthetic JSON only. No live Apache Submarine, exploit, API request, credential or external network is used.
