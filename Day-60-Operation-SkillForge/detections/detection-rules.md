# Detection Rules — SkillForge

| Rule | Event indicator | Severity | Analyst validation |
|---|---|---:|---|
| SF-01 | Repeated failed logins in a short period | High | Check account, source, and baseline |
| SF-02 | Successful login following repeated failures | High | Correlate authentication sequence and MFA |
| SF-03 | Suspicious PowerShell execution indicator | High | Review process lineage and approved change records |
| SF-04 | Unusual outbound data transfer | Medium | Validate destination, volume, and business purpose |

False-positive checks: mistyped passwords, approved admin scripts, software deployment, backup jobs, and known large-file transfers. A rule match is an investigation lead, not proof of compromise.
