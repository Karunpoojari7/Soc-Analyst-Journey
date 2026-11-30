# False Positive and Detection Limitation Review

## Operation AgentWatch

Dataset classification: Synthetic
Review type: Detection engineering assessment

### AGW-001 — Repeated Authentication Failures

Observation:
Multiple authentication failures originated from one IP address.

Potential benign explanation:
An automated service may have an outdated credential or configuration.

Required validation:
- Review authentication history.
- Confirm source IP ownership.
- Compare failures against the normal service baseline.
- Check whether failures occurred within a defined time window.

Limitation:
The current implementation counts failures across the entire dataset.
It does not yet implement a rolling time window.

### AGW-002 — Successful Authentication Without MFA

Observation:
A service account successfully authenticated without MFA.

Potential benign explanation:
Some non-interactive service accounts use alternative authentication controls.

Required validation:
- Review service-account policy.
- Check workload identity configuration.
- Verify credential rotation and token provenance.

Limitation:
The rule does not distinguish approved non-interactive authentication
from unauthorized MFA bypass.

### AGW-003 — AI Agent Reconnaissance

Observation:
The agent listed users and enumerated roles.

Potential benign explanation:
Approved inventory and access-review workflows may perform these actions.

Required validation:
- Compare actions with the agent's approved task profile.
- Check the identity and source IP.
- Review the authorization and execution context.

Limitation:
The current rule uses action-name matching rather than behavioral baselining.

### AGW-004 — Privileged Kubernetes Pod Creation

Observation:
A privileged pod creation event was recorded.

Potential benign explanation:
An approved infrastructure maintenance workflow may require elevated access.

Required validation:
- Inspect Kubernetes audit records.
- Verify namespace, service account and pod security context.
- Confirm the change ticket and workload owner.

Limitation:
The synthetic event does not include a complete Kubernetes audit record.

### AGW-005 — CI/CD Secrets Access

Observation:
The agent accessed a CI/CD secrets resource.

Potential benign explanation:
An approved deployment workflow may require access to a secret.

Required validation:
- Review the Jenkins audit trail.
- Verify job identity and authorization.
- Check secret-access policy and subsequent usage.

Limitation:
The current dataset does not establish whether secret values were
exfiltrated or misused.

## Overall Assessment

The six alerts represent suspicious simulated activity.

They do not independently establish a real compromise.

The highest-priority investigation areas are privileged infrastructure
changes and CI/CD secrets access.
