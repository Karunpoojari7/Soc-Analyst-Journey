# Detection rules
- HIGH_VALUE_TRANSFER: transaction >= ₹10 lakh (educational threshold); validate business purpose and approval.
- OTP_CONTROL_ANOMALY: OTP failed/bypassed; escalate and review auth/session audit.
- MAKER_CHECKER_SEPARATION: approved transfer has missing or identical maker/checker; verify independently.
- RAPID_TRANSFER_BURST: 3+ transfers from one account within 15 minutes; correlate with baseline.
- BENEFICIARY_FAN_OUT: 3+ distinct beneficiaries from one source; investigate new beneficiaries and downstream flow.

A match is an alert, not proof of compromise. Tune thresholds to approved bank policy.
