# Day 61 Lab Report — Operation BankShield

## Public case
Reports dated 20–22 December 2026 say approximately ₹92.54 crore was allegedly diverted from Bank of Maharashtra corporate accounts through 1,113 transactions to beneficiaries across 57 banks. Police reporting discussed suspected OTP and maker-checker control compromise. Later reporting described funds moving through multiple layers of suspected mule accounts. The full technical root cause remains under investigation.

## Exercise
An offline Python analyzer evaluates eight fabricated transactions for high value, OTP anomalies, maker-checker separation, rapid transfer bursts and beneficiary fan-out.

## Limitations
This is a defensive simulation, not a reproduction of the attack or a forensic conclusion. Thresholds are illustrative only.
