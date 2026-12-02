# TZRat Behaviour Detection Rules

## Rule TZR-001 — Untrusted Accessibility Service
Severity: HIGH

Condition:
An Accessibility service is enabled and the package is explicitly marked
untrusted in the supplied telemetry.

## Rule TZR-002 — Unexpected Wireless Debugging
Severity: HIGH

Condition:
Wireless Debugging is enabled by an unknown initiator.

## Rule TZR-003 — Unknown ADB Pairing
Severity: HIGH

Condition:
An ADB pairing event involves a peer marked untrusted.

## Rule TZR-004 — Unexpected ADB Listener
Severity: MEDIUM

Condition:
An ADB listener is observed on port 5555 with an unknown initiator.

## Rule TZR-005 — Suspicious Screen Streaming
Severity: HIGH

Condition:
A scrcpy process is reported as started by an unknown initiator.

## Rule TZR-006 — Uninstall Interference
Severity: HIGH

Condition:
An uninstall-interference event is reported.

## Correlation logic

Three or more alerts associated with the same device within ten minutes
create a correlated incident for analyst review.

## Important

These rules use synthetic fields and lab allow-list assumptions. They
are demonstration logic, not production Android EDR detections.
