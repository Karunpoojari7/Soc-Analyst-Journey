# Day 46 — TZRat Android RAT Investigation

## 1. Executive Summary

This investigation studied the reported TZRat Android Remote Access Trojan
and developed a defensive detection-engineering lab.

The practical work included a manual Android 16 security baseline review,
synthetic security-event generation, Python detection rules, incident
correlation, automated tests, and evidence integrity verification.

No malware was installed on the personal Android device.

## 2. Investigation Environment

- Mobile operating system: Android 16
- Workstation: Kali Linux
- Programming language: Python 3
- Dataset: Synthetic Android security telemetry
- Investigation type: Defensive SOC case study

## 3. Personal Device Baseline

The investigator manually inspected:
- Accessibility services
- Developer Options
- Wireless Debugging
- Google Play Protect
- Install unknown apps
- Device admin apps

The investigator reported that the inspected settings appeared to be
working normally.

This is a manual baseline result, not proof that the device is malware-free.

## 4. Threat Case

TZRat is an Android RAT reported by ESET Research.

The research describes abuse of Android Accessibility Services,
Wireless Debugging, ADB pairing, screen streaming using scrcpy,
data collection, and attempts to interfere with uninstall operations.

The initial distribution method was not established in the research.

## 5. Detection Engineering

Six behavioural detection rules were implemented:

- TZR-001: Untrusted Accessibility service
- TZR-002: Unexpected Wireless Debugging
- TZR-003: Unknown ADB pairing
- TZR-004: Unexpected ADB listener
- TZR-005: Suspicious screen streaming
- TZR-006: Uninstall interference

## 6. Event Correlation

The correlation engine groups alerts by device and identifies three or
more alerts occurring within a ten-minute window.

The generated synthetic sequence is expected to produce one correlated
incident on ANDROID-LAB-02.

## 7. Validation

Automated tests cover:
- Untrusted Accessibility service detection
- Unexpected Wireless Debugging detection
- Unknown ADB pairing detection
- Normal Play Protect event handling
- Multi-event correlation
- Insufficient-alert handling

Test results must be taken from the actual execution output.

## 8. Findings

The synthetic dataset demonstrates that the detector can identify
configured TZRat-like behaviours and correlate multiple alerts.

No suspicious event was collected from the personal Android device.
No real infection or compromise was established.

## 9. Limitations

- Synthetic telemetry only.
- No malware sample or APK analysis.
- No live device monitoring.
- No command-and-control analysis.
- No exploit or malicious pairing reproduction.
- Simplified detection and correlation logic.
- No confirmed malware attribution.

## 10. Recommendations

1. Keep Android and installed applications updated.
2. Review Accessibility permissions periodically.
3. Keep Wireless Debugging disabled when not required.
4. Review unknown application installation privileges.
5. Keep Google Play Protect enabled.
6. Review unfamiliar device administrator applications.
7. Investigate unexpected ADB pairings and screen-streaming activity.
8. Correlate multiple indicators before declaring an incident.

## 11. Analyst Conclusion

The Day 46 exercise demonstrates a defensive approach to Android RAT
investigation through configuration review, event-based detections,
correlation, and evidence documentation.

The synthetic alerts validate the lab logic only. They are not evidence
that TZRat infected the personal Android device.
