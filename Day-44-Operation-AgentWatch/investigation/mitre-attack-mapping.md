# MITRE ATT&CK Mapping — Operation AgentWatch

Dataset: Synthetic
Framework: MITRE ATT&CK Enterprise

| Rule | Observed behavior | ATT&CK technique | ID |
|---|---|---|---|
| AGW-001 | Repeated login failures | Brute Force | T1110 |
| AGW-002 | Authentication without MFA | Multi-Factor Authentication Interception or Bypass | T1111 |
| AGW-003 | User enumeration | Account Discovery | T1087 |
| AGW-003 | Role enumeration | Permission Groups Discovery | T1069 |
| AGW-004 | Privileged pod creation | Container Administration Command | T1609 |
| AGW-005 | Access to CI/CD secrets | Unsecured Credentials | T1552 |

## Analyst interpretation

### T1110 — Brute Force
Repeated authentication failures can indicate credential guessing.
The available dataset does not prove a brute-force campaign.

### T1111 — Multi-Factor Authentication Interception or Bypass
A successful login without MFA is an authentication-policy concern.
It does not by itself establish MFA interception or bypass.

### T1087 — Account Discovery
Listing user accounts may indicate identity reconnaissance.

### T1069 — Permission Groups Discovery
Enumerating roles may indicate privilege and permission discovery.

### T1609 — Container Administration Command
The privileged pod creation event warrants investigation of Kubernetes
administrative activity and authorization.

### T1552 — Unsecured Credentials
CI/CD secret access requires investigation of how credentials are stored,
accessed and protected. The event alone does not prove credential theft.

## Mapping limitations

The mapping is based on simulated event labels and analyst interpretation.
A production investigation would require complete source logs, identity
context, process information and infrastructure audit evidence.

Reference:
https://attack.mitre.org/
