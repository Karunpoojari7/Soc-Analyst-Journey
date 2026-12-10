# Detection Rules — Ivanti ITSM

| Rule | Signal | SOC response |
|---|---|---|
| IV-01 | JSON deserialization activity in inbound POST | Review application and WAF logs |
| IV-02 | Unauthenticated POST pattern | Correlate source and request context |
| IV-03 | Ivanti ITSM launches PowerShell/cmd.exe | Inspect EDR process tree and command-line telemetry |
| IV-04 | Unknown outbound HTTP from ITSM host | Review proxy, firewall and DNS records |
| IV-05 | Missing or unknown patch status | Confirm product branch and vendor update |

Correlate signals. An HTTP request alone does not prove successful RCE.
