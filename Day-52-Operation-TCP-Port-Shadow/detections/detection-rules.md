# Detection and Triage Rules — CVE-2026-143532

| Indicator | Meaning | Triage |
|---|---|---|
| KERNEL_BELOW_PUBLISHED_FIXED_RELEASE | Version below listed upstream fix | Prioritize vendor patch review |
| TCP_WILDCARD_LISTENER_PRESENT | Listener recorded on 0.0.0.0 | Identify service owner and exposure |
| UNTRUSTED_LOCAL_CODE_OR_USERS_POSSIBLE | Multiple trust levels may run code | Review account and workload isolation |
| VERIFY_DISTRIBUTION_VENDOR_ADVISORY | Version not covered by exact upstream table | Check distribution security tracker |

These are contextual review signals, not proof of exploitability or compromise.
