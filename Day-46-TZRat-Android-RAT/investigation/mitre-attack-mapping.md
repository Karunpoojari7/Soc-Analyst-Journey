# MITRE ATT&CK Mapping — TZRat Case Study

This document records candidate ATT&CK behaviour mappings for investigation.
Mappings are analytical hypotheses, not confirmation that every technique
was observed on a real device.

| Observed or reported behaviour | Candidate technique area | Analyst interpretation |
|---|---|---|
| Abuse of Android Accessibility Services | Abuse Accessibility Features | Potential interface observation and automated interaction |
| Collection of screen content | Screen Capture | Potential sensitive information collection |
| Collection of user input | Input Capture | Potential credential and input theft |
| ADB-based remote interaction | Remote Access / Android debugging abuse | Potential remote device control |
| Resistance to application removal | Impair Defenses / inhibit removal | Potential persistence or defense evasion |

## Important caveat

Validate the exact technique identifiers and platform applicability against
the current MITRE ATT&CK Mobile matrix before using this mapping in formal
threat intelligence or compliance reporting.

## Evidence distinction

The mapping is based on behaviours described in public TZRat research.
The local detection dataset is synthetic and does not demonstrate that
these techniques occurred on the investigator's personal Android device.
