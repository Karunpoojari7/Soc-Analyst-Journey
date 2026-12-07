# Detection Rules

| Rule | Lab condition | Severity |
|---|---|---|
| UNAUTHENTICATED_SUCCESS | authenticated=false with HTTP 2xx | Critical |
| UNAUTHORIZED_SUCCESS | authorized=false with HTTP 2xx | Critical |
| PRIVILEGED_ACTION_WITHOUT_AUTHZ | admin action and authorized=false | High |
| REPEATED_ACCESS_DENIAL | 2+ HTTP 401/403 from one source | Medium |

Illustrative rules for synthetic events. Validate gateway logging semantics and normal workflows before production use.
