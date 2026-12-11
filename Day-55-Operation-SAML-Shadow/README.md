# Day 55 — Operation SAML Shadow

A compact defensive SOC lab inspired by the reported PAN-OS SAML signature-validation vulnerability CVE-2026-0342.

## Run in Kali WSL
```bash
python3 scripts/analyze_pan_os_events.py
python3 -m unittest discover -s tests -v
cat output/alerts.json
sha256sum -c evidence/sha256-manifest.txt
```
Python standard library only. The analyzer reviews eight synthetic events for invalid or unverified SAML signatures, unexpected internal requests, and firewall reboot/health disruption.

Offline synthetic JSON only. No firewall, identity provider, SAML endpoint, exploit, or network traffic is contacted. Alerts are training heuristics, not proof of exploitation.
