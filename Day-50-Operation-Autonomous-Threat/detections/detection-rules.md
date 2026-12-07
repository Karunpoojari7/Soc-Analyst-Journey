# Day 50 Detection Rules

| Rule | Trigger in this lab | Analyst interpretation |
|---|---|---|
| RECONNAISSANCE_BURST | 5+ recon events from one source | Check asset exposure and request pattern |
| API_ENUMERATION | 5+ API query events from one source | Review endpoint diversity, authorization and volume |
| RAPID_ACCOUNT_CREATION | 3+ account creations from one source | Verify whether the workflow was approved |
| POSSIBLE_PASSWORD_SPRAY | 5+ failed logins across accounts from one source | Correlate with MFA, successful logins and identity logs |
| SUSPICIOUS_AGENT_INDICATOR | `ARTEX` string in user-agent/account field | Treat as a lead only; validate context |

Thresholds are teaching values for this synthetic dataset, not universal production thresholds.
