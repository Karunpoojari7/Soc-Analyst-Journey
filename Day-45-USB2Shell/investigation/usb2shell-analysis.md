# USB2Shell — Technical Investigation

## Vulnerability overview

USB2Shell is the reported Linux kernel vulnerability tracked as CVE-2026-98232. The issue concerns the SCSI core's handling of Command Duration Limits (CDL) information obtained while processing a storage device.

A malicious USB storage device may advertise support for the relevant ATA functionality. During device discovery, the kernel may process device-supplied MODE SENSE length information. Incorrect length validation can result in an out-of-bounds read and memory corruption.

Researchers reported chaining the issue into kernel memory manipulation and root-level command execution in a test environment. This is a vulnerability research demonstration, not evidence that every USB storage device can compromise every Linux system.

## Reported attack sequence

1. A USB storage device is connected.
2. Linux automatically discovers the storage device.
3. The relevant SCSI/CDL handling code processes device-supplied information.
4. Incorrect length handling can cause memory corruption.
5. Researchers demonstrated further exploitation under their test conditions.

## Important distinctions

- Normal USB enumeration is not evidence of USB2Shell exploitation.
- A USB storage device being detected by usb-storage does not prove the vulnerable code path was reached.
- A kernel version string alone is not enough to establish patch status because distributions may backport security fixes.
- This lab does not reproduce the exploit.

## Local system observations

The investigated native Kali system reported kernel 6.12.38+kali-amd64.

USB storage support and SCSI-related modules were observed. A SanDisk Cruzer Blade was enumerated and appeared as /dev/sdb.

The observed add/remove and SCSI discovery events were consistent with normal USB storage operation.

The available evidence does not establish whether the installed kernel package contains a backported fix. Patch status must be checked against the Kali package changelog and installed package version.

## Defensive recommendations

1. Install security updates supplied by the Linux distribution.
2. Verify the distribution's package changelog and security tracker for the relevant CVE.
3. Restrict physical access to systems where USB access is sensitive.
4. Use USB authorization or device allow-listing where appropriate.
5. Consider USBGuard for managed systems.
6. Disable USB storage support only where operationally appropriate and after considering recovery requirements.
7. Monitor kernel and udev events for unusual device activity.
8. Correlate USB events with user sessions and subsequent host activity.

## Scope and limitations

This investigation is a defensive monitoring exercise. It does not include exploit reproduction, malicious USB creation, kernel memory manipulation, or testing against university or third-party infrastructure.
