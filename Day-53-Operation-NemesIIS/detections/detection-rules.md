# Detection Rules — NemesIIS (CVE-2026-142748)

| Rule | Telemetry signal | Analyst action |
|---|---|---|
| NEM-01 | Unusually long URL path | Review IIS request context and client history |
| NEM-02 | Path-traversal-style path indicator | Correlate nearby requests and validate routing |
| NEM-03 | Cookieless-session marker | Review ASP.NET session handling |
| NEM-04 | Encoded Unicode marker | Preserve and inspect raw log encoding |
| NEM-05 | Unexpected child process from `w3wp.exe` | Escalate for EDR/process-tree investigation |

Request indicators are hunting leads; unexpected IIS worker child processes are a stronger endpoint signal. These rules do not replace vendor updates.
