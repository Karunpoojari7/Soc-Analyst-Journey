# USB Hardware Investigation Evidence

## Environment
- Operating system: Kali Linux
- Boot mode: Live system with persistence
- Kernel observed: 6.12.38+kali-amd64

## USB storage devices observed

### Kali boot and persistence device
- Device: /dev/sda
- Model: SanDisk 3.2Gen1
- Approximate capacity: 28.7 GiB
- Partitions: sda1, sda2
- Used for booting Kali and persistence
- This device was not modified during the investigation.

### Test USB device
- Device: /dev/sdb
- Model: SanDisk Cruzer Blade
- USB vendor ID: 0781
- USB product ID: 5567
- Approximate capacity: 57.7 GiB
- Partition: sdb1
- USB interface: Mass Storage
- Driver: usb-storage
- Reported transfer speed: 480 Mbps
- No mount point was shown in the supplied lsblk output.
- No write operation was performed.

## Kernel log observations

During connection and reconnection:
1. The kernel detected a new high-speed USB device.
2. USB vendor and product identifiers were enumerated.
3. The usb-storage driver detected a mass-storage device.
4. A SCSI host and disk device were created.
5. The disk appeared as /dev/sdb.
6. The partition appeared as /dev/sdb1.
7. On disconnection, the kernel reported removal of the device and its block devices.
8. On reconnection, the device was enumerated again.

## Udev observations

The udev monitor recorded:
- USB device add and remove events.
- USB mass-storage interface events.
- SCSI device events.
- Block device add and remove events.
- Driver identification as usb-storage.

## Driver and kernel configuration observations

The investigation observed:
- usb_storage module loaded.
- uas module loaded.
- SCSI support enabled as a module.
- USB storage support enabled as a module.
- USB UAS support enabled as a module.

## Assessment

The captured events are consistent with normal USB mass-storage enumeration and removal.

These observations do not demonstrate USB2Shell exploitation. They also do not prove that the running kernel is unaffected. The available logs do not establish whether the vulnerable Command Duration Limits code path was reached.

No malicious USB device, exploit payload, kernel memory modification, or unauthorized command execution was observed in this investigation.

## Evidence handling

The observations were transcribed from the investigator's terminal output. This document is a sanitized summary, not a raw forensic acquisition.

Sensitive serial numbers, filesystem UUIDs, and personal volume labels have intentionally been excluded.
