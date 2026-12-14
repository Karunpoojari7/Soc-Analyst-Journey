# Day 58 — Operation MiCollab Lockdown

## Objective
A short defensive SOC lab based on The Hacker News report (Dec. 14, 2026) about Mitel MiCollab and MiVoice Business Solution Virtual Instance (MiVB SVI) flaws reportedly under active exploitation.

## Reported case facts
Mitel said the flaws affecting MiCollab and MiVB SVI were being actively exploited. It released an updated MiCollab hardening script on Dec. 10, 2026, adding compatibility. Security updates were still being developed. Mitel did not disclose attack details, threat actors, or exploitation scale.

Reported affected versions:
- MiCollab 10.3 (10.3.0.18) and earlier
- MiVoice Business Solution Virtual Instance R2.1.0.9 and earlier

Five related CVEs: CVE-2026-133275, CVE-2026-133303, CVE-2026-133311, CVE-2026-133323, CVE-2026-133324.

## Run the lab
```bash
python3 scripts/analyze_events.py
python3 -m unittest discover -s tests -v
```
Review `output/alerts.json` and `reports/lab-report.md`.

## Detection focus
Authentication-failure bursts, untrusted access to the Audio, Web and Video Conferencing (AWV) component, file-upload events, command-execution indicators in audit telemetry, and sensitive-data access.

## Defensive priorities
Inventory exact product versions and exposure; follow current Mitel advisory and approved hardening guidance; restrict AWV exposure where appropriate; preserve and correlate application, identity, host, and network logs; apply vendor updates when available.

Do not run unverified scripts on production systems. Test vendor-provided hardening scripts in an approved staging environment first.

## Safety and sources
All events are fabricated. This package does not scan, exploit, or contact Mitel systems and does not execute Mitel's hardening script.
- https://thehackernews.com/2026/12/mitel-issues-revised-micollab-hardening.html
- https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html
