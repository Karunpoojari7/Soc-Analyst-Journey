# Analyst Notes

## Investigation questions
1. Is the MiCollab or MiVB SVI instance internet-facing?
2. What exact product version/build is deployed?
3. Is external AWV access required?
4. Do authentication failures precede a successful login?
5. Was an uploaded file subsequently accessed or executed?
6. Do host and network logs show unexpected processes or outbound connections?
7. Is there evidence of sensitive-data access?

## Evidence handling
Preserve original application, identity, host, and network logs. Normalize timestamps with timezone. Hash exported evidence and document collection. Avoid unapproved production changes during evidence collection.

## Response priorities
Confirm inventory and exposure; follow current Mitel guidance; restrict AWV exposure where appropriate; correlate suspicious uploads, process activity, identity events, and outbound traffic; apply vendor updates when available.

All events in this exercise are fabricated.
