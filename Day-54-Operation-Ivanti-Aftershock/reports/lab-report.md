# Day 54 — Operation Ivanti Aftershock: Lab Report

## Objective
Practice SOC triage for suspicious Ivanti ITSM activity using synthetic telemetry.

## Case summary
CVE-2026-126124 is a CVSS 10.0 unauthenticated RCE flaw caused by deserialization of untrusted data in Ivanti ITSM. Previdian observed a JSON-based .NET deserialization attempt against a decoy honeypot. The captured command was designed to invoke PowerShell and make an outbound HTTP request to verify execution.

The attempt could not be confidently attributed to CVE-2026-126124 versus earlier similar flaws CVE-2026-12744 and CVE-2026-12745.

## Method and safety
A Python analyzer reviewed eight synthetic events. No live target, exploit, payload or real customer telemetry was used.

## Conclusion
Verify patches, monitor ITSM process trees, and correlate suspicious requests with outbound connections. A honeypot attempt is evidence of targeting activity, not proof of production compromise.
