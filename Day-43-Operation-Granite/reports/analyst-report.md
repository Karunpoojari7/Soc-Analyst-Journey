# Day 43 – Operation Granite
## SOC Analyst Investigation Report

### 1. Investigation Overview

This lab investigates simulated developer-account and
software supply-chain security activity inspired by
public reporting about the SAP security incident.

### 2. Dataset

- Source: Synthetic GitHub audit events
- Total events: 8
- Environment: Controlled training simulation

### 3. Detection Findings

1. Possible Developer Token Misuse
   - Token used from a different IP than its creation IP.
   - Severity: HIGH

2. Unexpected Branch Protection Change
   - Repository protection settings were modified.
   - Severity: HIGH

3. Unexpected CI/CD Workflow Modification
   - Automated workflow modification was observed.
   - Severity: HIGH

### 4. Recommended Investigation

- Verify developer identity and token usage.
- Review GitHub audit events.
- Inspect repository and branch protection changes.
- Examine CI/CD workflow modifications.
- Review build artifacts and code-signing activity.
- Revoke compromised credentials if confirmed.

### 5. Analyst Assessment

The synthetic events demonstrate how suspicious developer
token usage and repository configuration changes can
indicate potential software supply-chain risk.

The available synthetic evidence does not establish
actual source-code theft, malicious code deployment,
or compromise of a real organization.

### 6. Conclusion

This exercise demonstrates basic detection of suspicious
developer token usage, repository configuration changes,
and CI/CD workflow modifications using Python.

The investigation is a defensive simulation and does
not reproduce or confirm the actual SAP incident.
