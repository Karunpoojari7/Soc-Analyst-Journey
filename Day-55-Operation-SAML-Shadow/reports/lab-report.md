# Day 55 — Operation SAML Shadow: Lab Report

## Objective
Practice SOC triage of suspicious PAN-OS SAML authentication, firewall-originated internal requests and device availability events.

## Case summary
Palo Alto Networks disclosed CVE-2026-0342, an improper signature-validation flaw in PAN-OS SAML authentication, rated CVSS 8.3 (High). An unauthenticated attacker may cause denial of service or unauthorized requests to internal services. Repeated attempts can reboot a firewall into maintenance mode. The vendor reported exploit attempts against unpatched devices without mitigations.

## Method
A Python standard-library analyzer reviews eight synthetic JSON events. Five unit tests validate detection behavior.

## Conclusion
Correlate SAML validation, internal request, and device health telemetry. Confirm affected builds and mitigations with the vendor advisory. The synthetic alerts do not establish exploitation of a real firewall.
