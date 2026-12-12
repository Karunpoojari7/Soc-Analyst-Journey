# Day 56 — Operation Vite Havoc: Lab Report
## Objective
Practice identifying suspicious behavior around exposed Vite development servers and a reported Havoc delivery chain.

## Case
CVE-2026-140097 is an improper escaping flaw in Vite, rated CVSS 9.1. Reporting describes arbitrary file reads and remote code execution against network-exposed development servers.

## Method and results
An offline Python analyzer processes eight synthetic events. Five unit tests cover baseline behavior, exposed servers, suspicious Node child processes, beaconing and process-hollowing indicators. Severity-ranked output is written to `output/alerts.json`.

## Conclusion
Do not expose development servers to untrusted networks. Patch Vite, restrict reachability, monitor Node process trees and correlate endpoint/network telemetry. Patching alone does not prove that a previously exposed host was never compromised.
