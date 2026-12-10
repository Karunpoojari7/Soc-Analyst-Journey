# Analyst Notes — Day 54

Previdian observed an exploitation attempt against an Ivanti ITSM decoy honeypot. The request was an HTTP POST containing a JSON-based .NET deserialization payload. The captured command was designed to use PowerShell and initiate an outbound HTTP request to test whether RCE worked.

## Attribution caveat
Previdian could not determine whether the attempt targeted CVE-2026-126124 or earlier similar flaws CVE-2026-12744 / CVE-2026-12745. Exact payload details were withheld. Do not attribute the honeypot event definitively to one CVE.

## Triage
1. Inventory Ivanti ITSM cloud and on-prem deployments and exact versions.
2. Confirm the applicable security patch on each on-prem branch.
3. Correlate unusual JSON POST requests with EDR process trees.
4. Hunt for PowerShell/cmd.exe launched by ITSM processes.
5. Review proxy, firewall and DNS logs for unexpected outbound connections.
6. Preserve timestamps, host identifiers, application logs and EDR evidence.
