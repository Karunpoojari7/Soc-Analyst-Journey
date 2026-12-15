# Synthetic triage heuristics

These are training heuristics, not vendor signatures or production-ready detections.

1. Review OnPremises inbound connectors that relay externally, especially if owner, source infrastructure or business purpose is unknown.
2. Compare connector identity and source IP with approved configuration records.
3. Correlate visible From, envelope MAIL FROM, SPF identity, DKIM signing domain, DMARC alignment, ARC chain and message route.
4. Treat SPF/DMARC pass as one signal, not proof that the visible brand authorized the message.
5. Escalate unexpected relay paths and mixed authentication outcomes.

Preserve the original message with complete headers, message trace, connector configuration snapshot, UTC timestamps, source IPs and analyst notes. Sanitize tenant IDs, addresses and internal IPs before publishing evidence.
