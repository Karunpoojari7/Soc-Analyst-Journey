# Analyst Notes
## Known from ESET reporting
- RandReaper is a Rust-based UEFI wiper; activity is tracked as Rusty Boots.
- Target: Israeli construction and device-manufacturing company with defense-industry ties.
- ESET did not attribute activity to a known APT group.
- Initial access and exact execution method are unknown.
- UEFI component is designed to overwrite block devices with random data using RDRAND.
- Legacy BIOS path attempts primary-disk overwrite and MBR modification.
- Unsigned UEFI component should be blocked by Secure Boot; no bypass exploit evidence was reported.
- Installer appeared to have problems discovering the EFI System Partition.

## Triage
1. Identify affected endpoints and firmware mode.
2. Verify Secure Boot against the approved baseline.
3. Review EFI and boot configuration changes using approved forensic tooling.
4. Preserve EDR, endpoint, identity, and change-management logs.
5. Verify offline backups and restoration procedures.

The events in this lab are fictional training data, not telemetry from the reported victim.
