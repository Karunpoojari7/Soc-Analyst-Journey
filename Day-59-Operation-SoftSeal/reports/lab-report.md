# Day 59 Lab Report — Operation SoftSeal

Objective: practise defensive review of synthetic email-routing telemetry inspired by the reported Microsoft 365 campaign.

Scope: four fabricated events, offline analysis only. No live tenant, mailbox, SMTP, DNS or email delivery.

Expected results: four events analysed; three escalated for review. The heuristic looks for unusual OnPremises connector relay paths, mixed authentication results and sender-domain mismatch.

Interpretation: escalation is not proof of maliciousness. A no-match result is not a safety verdict. Validate connector ownership, source IP allowlists, message trace, header alignment and business justification.

Lessons: email authentication is contextual; connector configuration is part of the security boundary; routing and authentication evidence must be correlated.
