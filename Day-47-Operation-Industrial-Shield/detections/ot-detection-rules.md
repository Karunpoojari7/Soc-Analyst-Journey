# OT Detection Rules

All rules in this lab operate on synthetic JSON events.

| Rule | Condition | Severity | Analyst action |
|---|---|---|---|
| OT-001 | remote_connection with approved=false | HIGH | Verify source, identity and approved remote-access records |
| OT-002 | engineering_login with maintenance_window=false | HIGH | Check maintenance schedule and account ownership |
| OT-003 | plc_project_change with change_authorized=false | CRITICAL | Escalate for controller-change validation and engineering review |
| OT-004 | hmi_value_change with change_authorized=false | HIGH | Validate the change against an approved work order |

## Detection limitations

- A missing authorization field does not automatically mean unauthorized activity.
- These rules use explicit Boolean false values.
- Real deployments need asset-specific allowlists, identity context, time synchronization and approved change records.
- Do not automatically modify or shut down an industrial controller based on these alerts.
- Validate suspected changes with the responsible OT engineering team.
