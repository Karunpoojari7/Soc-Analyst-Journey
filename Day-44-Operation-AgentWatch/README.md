# Day 44 — Operation AgentWatch

## Detecting AI-Agent-Driven Intrusion Patterns

A defensive SOC investigation lab focused on suspicious activity involving AI automation identities, cloud infrastructure, Kubernetes and CI/CD environments.

All telemetry is synthetic and intended for security training.

## Objectives

- Detect repeated authentication failures.
- Identify successful authentication without MFA.
- Detect identity and role reconnaissance.
- Identify privileged Kubernetes pod creation.
- Detect CI/CD secrets access.
- Correlate security alerts into incidents.
- Validate evidence integrity using SHA-256.
- Produce an analyst incident report.

## Detection Rules

| Rule | Detection | Severity |
|---|---|---|
| AGW-001 | Repeated authentication failures | Medium |
| AGW-002 | Successful login without MFA | High |
| AGW-003 | AI agent reconnaissance | High |
| AGW-004 | Privileged Kubernetes pod creation | Critical |
| AGW-005 | CI/CD secrets access | Critical |

## Project Structure

- data/raw — Synthetic security telemetry
- scripts — Generation, detection, correlation and validation
- output — Detection alerts and correlated incidents
- evidence — SHA-256 evidence manifest
- investigation — False-positive review and ATT&CK mapping
- reports — Final incident report
- tests — Automated detection tests

## Execution

Run from this directory:

1. python3 scripts/generate_logs.py
2. python3 scripts/detect_threats.py
3. python3 scripts/correlation_engine.py
4. python3 scripts/validate_detections.py
5. python3 -m unittest discover -s tests -v
6. python3 scripts/hash_evidence.py
7. python3 scripts/verify_evidence.py

## Limitations

This lab uses synthetic telemetry and simplified rule-based detection. It does not connect to production cloud infrastructure, Kubernetes, Jenkins or an actual AI agent.

The alerts are suspicious indicators, not proof of a real compromise.

## Author

Karun H G  
MCA — Cybersecurity

## Disclaimer

All IP addresses and security events in this dataset are synthetic. No real organization or infrastructure is targeted.
