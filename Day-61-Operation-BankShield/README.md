# Day 61 — Operation BankShield
## Defensive SOC case study: Bank of Maharashtra corporate banking fraud

Public reports dated 20–22 December 2026 describe an alleged ₹92.54 crore fraud involving corporate accounts and the MahaPay platform. Police reporting discussed suspected OTP and maker-checker control compromise. The bank disclosed a cybersecurity incident and said assessment/remedial work was underway. The precise technical root cause remains under investigation.

This offline lab uses only fabricated transaction events. It does not connect to any bank or reproduce an exploit.

Run:
```bash
python scripts/analyze_events.py
python -m unittest discover -s tests -p 'test_*.py' -v
sha256sum -c evidence/sha256-manifest.txt
```
