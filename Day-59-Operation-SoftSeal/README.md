# Day 59 — Operation SoftSeal
## Microsoft 365 email-authentication bypass case study

The Hacker News report (14 Dec 2026) describes SoftSeal, a campaign that began in October 2026 and impersonated over 100 brands. Guardio estimated tens of millions of authenticated emails. The reported technique abused Microsoft 365 tenant routing, an inbound connector configured as OnPremises, and Enhanced Filtering in Exchange Online Protection.

### Reported flow
1. An attacker creates a Microsoft 365 tenant and connects an attacker-controlled mail server through an inbound connector.
2. A forged header contains an IP copied from the impersonated brand's SPF record, influencing Enhanced Filtering's SPF result.
3. Microsoft signs the authentication information and relays the message through shared outbound infrastructure.
4. A receiving system may trust the Microsoft-originated message and accept it despite the forged brand identity, under the relevant connector configuration.

Microsoft shipped an out-of-band Microsoft Defender for Office 365 fix on 6 Dec 2026 and took action against tenants used in the activity. Microsoft said there was no evidence of unauthorized access to customer tenants, mailboxes or data.

### Learning goals
- Interpret SPF, DKIM, DMARC and ARC as separate signals, not proof of brand ownership.
- Review inbound connector inventory and connector scope.
- Correlate connector identity, source IP, envelope sender, visible From domain, authentication results and routing.
- Preserve headers and message-trace evidence for investigation.

### Safe lab
Offline synthetic JSON only. No live Microsoft 365 tenant, SMTP, DNS, real email, mailbox, or connector changes. Sample data is invented and is not an indicator of compromise.

Run:
```bash
python scripts/analyze_events.py
python -m unittest discover -s tests -p "test_*.py" -v
sha256sum -c evidence/sha256-manifest.txt
```
Expected: 4 events analysed, 3 escalated for review, 4 tests pass.

The analyzer is a teaching heuristic, not Microsoft's detection logic or a production rule. A no-match result does not mean safe.
