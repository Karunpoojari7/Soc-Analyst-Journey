# Repeated Failed Authentication Detection

## Investigation Summary

- **Event ID:** 4625
- **Observation period:** 7 days
- **Observed failures:** 3
- **Detection threshold:** 3 failures per account
- **Matched accounts:** 1

## Detection Result

The authentication hunting script identified one account with three failed logon events during the seven-day observation period.

## SOC Assessment

Repeated failed authentication was detected. However, the events were distributed across multiple days, and no rapid brute-force pattern was established.

No confirmed malicious activity was identified from the available evidence.

## Investigation Limitations

- The current detector groups failed logons by account only.
- It does not evaluate time-window bursts.
- It does not detect distributed password-spraying behaviour.
- A threshold match is an investigation trigger, not proof of an attack.

## Next Steps

Improve the detection script to identify repeated failures within a defined time window and investigate source-based patterns.
