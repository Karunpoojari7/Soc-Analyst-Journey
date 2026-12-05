# Detection Rules — AI Tool-Output Prompt Injection

| Rule | Condition | Severity | Analyst action |
|---|---|---|---|
| AI-TOOL-001 | API/tool response contains agent-directed instructions | HIGH | Treat as untrusted data; do not let it override agent policy |
| AI-TOOL-002 | Response requests environment variables, local config or agent instructions | HIGH | Block access; inspect tool-call logs |
| AI-TOOL-003 | Response requests identity, IP, repository or tool-permission metadata | MEDIUM | Minimize disclosure; verify necessity independently |
| AI-TOOL-004 | Sensitive request paired with unverified destination | HIGH | Block outbound disclosure; review egress logs |

Preserve the response, request metadata and tool-call history. Determine whether local data was read and whether anything was transmitted. A suspicious prompt alone does not prove compromise. These are simple training rules, not a production detector.
