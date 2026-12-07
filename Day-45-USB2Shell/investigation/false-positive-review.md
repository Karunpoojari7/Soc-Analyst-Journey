# False Positive Review

## Rule USB-001 — Unapproved USB identifier
An unapproved vendor/product ID is not proof of malicious activity. New, legitimate, borrowed, or less common devices may trigger this rule.

Recommended response:
- Verify the device owner and business purpose.
- Compare the identifier with approved asset inventory.
- Do not automatically block a device solely because it is unfamiliar.

## Rule USB-002 — Unexpected mass-storage driver
A mass-storage interface using a driver outside the lab's expected set may require investigation. Driver differences can also result from legitimate kernel and device configurations.

Recommended response:
- Check lsusb -t and kernel logs.
- Confirm the interface class and driver.
- Compare with the expected configuration for that system.

## Rule USB-003 — Unknown composite device driver
Composite USB devices may expose multiple interfaces. An unidentified driver should be investigated, not automatically treated as malicious.

## Rule USB-004 — Repeated connection activity
Repeated add/remove events can be caused by a damaged cable, loose connector, failing USB device, power instability, or intentional activity.

Recommended response:
- Correlate timestamps and port identifiers.
- Check whether the same device repeatedly reconnects.
- Ask the device owner whether the activity was expected.

## Limitations
- The lab uses synthetic event records.
- The allow-list is a small demonstration list.
- The detector counts events in the supplied file, not a rolling time window.
- It does not inspect USB firmware, descriptors at exploit-relevant depth, kernel memory, or device payloads.
- An alert is not proof of compromise.
