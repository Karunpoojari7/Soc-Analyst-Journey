# TZRat Android RAT — Attack Chain Analysis

## Case overview

TZRat is a financially motivated Android Remote Access Trojan documented by ESET Research.

The research describes its abuse of Accessibility Services, Android Debug Bridge (ADB), and scrcpy to control a compromised Android device and secretly stream its screen.

## Observed attack sequence

### 1. Initial application execution
TZRat impersonates Google Chrome. Its initial distribution method was not established by ESET.

### 2. Accessibility abuse
The malware asks the user to enable its Accessibility Service. This allows it to read displayed text and interact with the device interface.

### 3. Developer settings manipulation
The malware navigates Android settings to enable Developer Options and Wireless Debugging.

### 4. ADB self-pairing
The malware reads the displayed pairing code and pairs the device with its own ADB client.

The paired device name reported by ESET is:
tz-admin@android

### 5. Shell-level activity
The malware uses ADB shell capabilities as the shell user, UID 2000.

### 6. Screen streaming
The malware bundles scrcpy and uses it to stream the device screen. ESET reports that this can avoid the usual MediaProjection consent prompt and screen-capture indicator.

### 7. Credential collection
The malware can capture displayed input, passwords, lock-screen credentials, and other sensitive information.

### 8. Persistence and removal interference
The malware can enable device administrator rights and use Accessibility Services to interfere with uninstall attempts.

## Important research distinction

ESET suggested that AI might assist with interpreting unfamiliar screens and generating navigation instructions. ESET explicitly stated that it did not have evidence proving this hypothesis.

## Defensive detection opportunities

- Unexpected Accessibility Service activation
- Unexpected Wireless Debugging activation
- Unknown ADB pairing
- Unusual shell activity
- Suspicious screen streaming
- Unexpected device administrator privileges
- Interference with application removal

## Investigation conclusion

The lab reproduces selected behavioural indicators using synthetic events only. It does not reproduce TZRat or establish infection of a real Android device.
