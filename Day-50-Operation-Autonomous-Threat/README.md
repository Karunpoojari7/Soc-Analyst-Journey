# Day 50 — Operation Autonomous Threat

An easy, offline SOC detection lab inspired by the FBI/CISA warning about agentic offensive frameworks.

## Requirements
- Python 3.9+ (standard library only)

## Run
```bash
python3 scripts/analyze_events.py
python3 -m unittest discover -s tests -v
cat output/alerts.json
```

## What it detects
Reconnaissance bursts, API enumeration, rapid account creation, possible password spraying, and an ARTEX-like string indicator.

## Safety
All events are synthetic. This lab does not run an AI agent, scan systems, send traffic, access secrets, or attempt exploitation. Thresholds are illustrative and should be tuned using authorized environment baselines.
