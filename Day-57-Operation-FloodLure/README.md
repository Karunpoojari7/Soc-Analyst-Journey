# Day 57 — Operation FloodLure
A short offline defensive SOC lab inspired by reporting on StormBamboo's Nepal–Tibet flood-themed spear-phishing campaign and Sliver delivery.
## Run on Android Termux
```bash
pkg update
pkg install python
python scripts/analyze_events.py
python -m unittest discover -s tests -v
cat output/alerts.json
sha256sum -c evidence/sha256-manifest.txt
```
Python standard library only. Eight synthetic events. No real phishing, malicious archives, malware, Sliver, or network activity.
