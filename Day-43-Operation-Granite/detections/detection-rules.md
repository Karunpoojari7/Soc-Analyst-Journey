# Day 43 – Operation Granite Detection Rules

## Rule 1: Possible Developer Token Misuse

Objective:
Identify a developer access token being used from an IP
different from the IP where the token was created.

Detection:
- Record the IP associated with token creation.
- Monitor subsequent token usage.
- Alert when token usage originates from a different IP.

Severity: HIGH

MITRE ATT&CK:
T1528 – Steal Application Access Token

Analyst action:
Verify the developer's activity, token ownership and
source IP. Revoke the token if compromise is confirmed.

## Rule 2: Unexpected Branch Protection Change

Objective:
Identify unexpected changes to repository branch protection.

Detection:
- Monitor branch protection modification events.
- Verify whether the change was authorized.

Severity: HIGH

Analyst action:
Review audit logs and repository administration activity.

## Rule 3: Unexpected CI/CD Workflow Modification

Objective:
Identify unexpected changes to automated build workflows.

Detection:
- Monitor workflow modification events.
- Review the modified workflow and associated commits.

Severity: HIGH

Analyst action:
Validate the change with the repository owner and
review any resulting builds or releases.

Note:
These are synthetic training detections, not confirmed
findings from the SAP incident.
