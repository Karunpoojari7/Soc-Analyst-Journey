# Analyst Notes — Day 57
The Dec. 13, 2026 report says Volexity attributed the campaign to StormBamboo. Flood-related emails sought help verifying casualties and missing persons after the Aug. 26, 2026 Nepal–Tibet floods. More than 200 targets were contacted, mainly Tibetan and Nepalese organisations and some international entities.
The report describes a compromised Bagmati Provincial Government mailbox, malicious archives hosted on compromised legitimate Indian websites, nested TAR.GZ/ZIP delivery, HEADACHE (Roxwrapper), and Sliver. Another route used a Word document with an embedded OLE object.
## Triage
1. Preserve original email and full headers.
2. Verify sender identity through a separate trusted channel.
3. Review URL-click, proxy, DNS and download logs.
4. Inspect archive extraction and endpoint process telemetry.
5. Hunt for unexpected DLL loading and periodic outbound connections.
6. Isolate suspected endpoints under incident-response policy.
7. Revoke sessions/reset credentials if account compromise is confirmed.
Do not open suspicious attachments. This lab uses invented telemetry, not actual IOCs.
