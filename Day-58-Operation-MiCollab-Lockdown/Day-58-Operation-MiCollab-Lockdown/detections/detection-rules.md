# Detection Rules

| Rule | Synthetic condition | Severity | Triage |
|---|---|---|---|
| AUTH_FAILURE_BURST | auth_failure with failure_count >= 5 | Medium | Review source, account, time window, and subsequent successes |
| UNTRUSTED_AWV_ACCESS | AWV component and source_trust=untrusted | Medium | Confirm exposure is expected and policy-compliant |
| FILE_UPLOAD_INDICATOR | file_upload event | High | Validate uploader, file, hash, destination, and follow-on activity |
| COMMAND_EXECUTION_INDICATOR | process_audit command_indicator=true | High | Correlate account, parent/child process, host, and network logs |
| SENSITIVE_DATA_ACCESS | sensitive_access event | Medium | Correlate with preceding identity and process events |

These simple rules can produce false positives. A match is not proof of exploitation or attribution.
