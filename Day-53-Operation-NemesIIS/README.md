# Day 53 — Operation NemesIIS

A short defensive SOC lab for CVE-2026-142748, a critical unauthenticated RCE flaw affecting classic ASP.NET on .NET Framework hosted by IIS.

## Run in Termux
Install Python with `pkg install python`, then:
```bash
python scripts/analyze_iis_events.py
python -m unittest discover -s tests -v
cat output/alerts.json
sha256sum -c evidence/sha256-manifest.txt
```
Python standard library only. No root, extra packages, Windows/IIS install, or live target needed.

The analyzer reviews synthetic IIS telemetry for unusually long paths, path-traversal-style indicators, cookieless-session markers, encoded Unicode markers, and unexpected child processes of `w3wp.exe`.

Safety: offline JSON only. No live requests, exploit payloads, sockets, credentials, or real IIS logs. Alerts are heuristic and not proof of compromise.
