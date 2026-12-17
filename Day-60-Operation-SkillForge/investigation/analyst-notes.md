# Analyst Notes — Day 60

## Scenario
A fictional environment generated authentication, endpoint, change-management, and network events.

## Triage sequence
1. Confirm timestamp, host, user, and source context.
2. Correlate repeated failures with any subsequent successful login.
3. Review suspicious script execution with process lineage and approved change records.
4. Compare outbound transfer volume and destination against normal behaviour.
5. Assign severity based on impact, confidence, and scope.
6. Record evidence, uncertainties, and recommended next steps.

A successful login after failures does not prove compromise. An encoded PowerShell indicator does not prove malware. A large outbound transfer does not automatically prove exfiltration. Validate context before escalation. All lab telemetry is fictional.
