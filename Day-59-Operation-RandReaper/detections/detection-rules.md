# Detection Rules
| ID | Signal | Severity | Triage |
|---|---|---|---|
| RR-01 | Unsigned EFI/boot component | High | Validate signer, provenance, and change ticket |
| RR-02 | Unexpected EFI boot-file change | Critical | Preserve logs; verify boot-chain integrity |
| RR-03 | Secure Boot changes from enabled to disabled | Critical | Confirm authorised change and investigate actor |
| RR-04 | Broad block-device overwrite indicator | Critical | Escalate as destructive activity |
| RR-05 | MBR modification attempt | High | Validate maintenance activity and recovery readiness |

Correlate host, time, process lineage, firmware mode, Secure Boot state, change records, and backup status. A single event does not prove RandReaper infection. Check for authorised firmware updates, imaging, OEM utilities, and planned configuration changes.
