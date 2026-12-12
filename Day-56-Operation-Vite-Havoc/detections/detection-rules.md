# Detection Rules — Vite / Havoc
| Rule | Indicator | SOC response |
|---|---|---|
| VITE-01 | Network-exposed Vite dev server | Restrict to trusted interfaces/VPN; inventory exposure |
| VITE-02 | Node/Vite spawning PowerShell or curl | Review process tree and command-line telemetry |
| VITE-03 | Unexpected `cellbudget.exe` download | Escalate and search endpoint telemetry |
| VITE-04 | Battery-chemistry TSV staging near loader | Preserve file metadata; investigate context |
| VITE-05 | Kubernetes API-lookalike HTTPS beacon on non-Kubernetes host | Correlate DNS, proxy, TLS and EDR data |
| VITE-06 | DLL/process-hollowing indicator in `dllhost.exe` | Escalate to endpoint investigation |
Correlate multiple signals; do not alert solely on a filename or URL string.
