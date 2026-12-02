# TZRat Detection — False Positive Review

## TZR-001: Untrusted Accessibility service

Legitimate password managers, assistive technologies, accessibility tools,
and automation applications may use Accessibility Services.

Analyst action:
- Identify the application and developer.
- Confirm whether the user installed and expects the service.
- Review its permissions and purpose.
- Do not classify it as malware based on this signal alone.

## TZR-002: Unexpected Wireless Debugging

Developers may legitimately use Wireless Debugging.

Analyst action:
- Ask whether the user enabled it.
- Review the device's development activity.
- Investigate unexpected changes in context with other events.

## TZR-003: Unknown ADB pairing

An unfamiliar pairing can be caused by legitimate testing or device support.

Analyst action:
- Verify the pairing device with the owner.
- Review whether the pairing was expected.
- Escalate unexplained pairings for investigation.

## TZR-004: ADB listener on port 5555

Port 5555 is not proof of malware. Development tools and authorized
debugging workflows may use ADB.

Analyst action:
- Verify the listener process and device configuration.
- Establish whether debugging was authorized.
- Correlate with pairing and other events.

## TZR-005: scrcpy process

scrcpy is a legitimate Android screen-mirroring application.
Its presence is not inherently malicious.

Analyst action:
- Verify installation source and process owner.
- Confirm whether screen mirroring was authorized.
- Investigate unexplained execution alongside ADB events.

## TZR-006: Uninstall interference

Application removal problems may be caused by device policy,
device administration, operating-system restrictions, or application bugs.

Analyst action:
- Identify the application and active device policies.
- Check whether the behaviour is reproducible.
- Do not assume malicious persistence from one failed uninstall.

## Detection limitations

- All lab events are synthetic.
- The rules are behavioural indicators, not malware signatures.
- No Android system telemetry was collected from the personal phone.
- The detector does not inspect APK files or application code.
- The detector does not contact a command-and-control server.
- The detector does not establish infection or attribution.
- Correlation is based on event timestamps and device identifiers.
