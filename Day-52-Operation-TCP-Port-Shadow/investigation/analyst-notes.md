# Analyst Notes — Day 52

Case: CVE-2026-143532, Linux TCP port hijacking caused by an incomplete comparison in the SO_REUSEPORT bind-cache fast path.

Investigate the running kernel and distribution build; vendor backports; TCP listeners on 0.0.0.0; untrusted local users/jobs/containers; and unexpected connection handling or listener changes.

Response: prioritize the distribution's fixed kernel and reboot under change control. Assess local-user or port-binding restrictions carefully because broad mitigations may have side effects.

Synthetic inventory only; no port hijack is demonstrated and no compromise is established.
