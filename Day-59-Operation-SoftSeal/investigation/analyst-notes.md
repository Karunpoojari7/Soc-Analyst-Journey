# Analyst notes — Day 59

The reported issue is an email-routing trust-boundary problem. The article says impersonated brands had properly configured email authentication; the weakness was in how Microsoft 365 routing and connector context interacted.

Questions:
- Is the inbound connector required, approved and correctly scoped?
- Which hosts/IPs may submit through it?
- Is it being used to relay bulk email to the internet?
- Do visible From, envelope sender, DKIM signing domain and DMARC alignment make sense?
- Does the ARC chain preserve trustworthy authentication context?
- Do message traces show an unexpected route through shared outbound infrastructure?

Prioritize impersonation of finance, identity, HR, executives and vendors. The article does not report unauthorized access to customer mailboxes or tenant data; do not describe this case as a confirmed customer-tenant compromise.
