# Day 53 — Operation NemesIIS: Lab Report

## Objective
Practice SOC triage of synthetic IIS telemetry related to CVE-2026-142748.

## Background
The Hacker News reported a critical CVSS 9.8 unauthenticated RCE flaw in classic ASP.NET on .NET Framework hosted by IIS. The issue is in the runtime compilation pipeline and may affect third-party applications using the framework. ASP.NET Core and .NET 5+ are not affected according to the report.

## Method
A Python script reviews eight synthetic IIS events for request-path and endpoint-process indicators, then assigns heuristic severity and triage guidance.

## Safety
No live IIS server, internet target, exploit, payload, or real log was used. All events and addresses are synthetic.

## Conclusion
Inventory classic ASP.NET exposure, prioritize patching internet-facing systems, review IIS request telemetry, and correlate suspicious activity with EDR process trees. Alerts require validation and do not establish compromise.
