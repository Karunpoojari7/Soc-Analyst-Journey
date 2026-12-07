# Day 48 — Operation IPv6 Shadow

Safe abstract Python simulation of CVE-2026-139281. No IPv6 packets, sockets, kernel exploit, firewall changes or network traffic are used.

Run:
```bash
python3 scripts/simulate_conntrack_mismatch.py
python3 -m unittest discover -s tests -v
```

The model illustrates an 8-bit offset truncation (260 becomes 4) and a conceptual mismatch: conntrack interprets UDP/53 while the receiver sees UDP/9999. The corrected model retains the full offset. Values are teaching abstractions, not a packet recipe or reproduction. A passing lab does not establish whether your own kernel is vulnerable; check your distribution's advisory and package status.
