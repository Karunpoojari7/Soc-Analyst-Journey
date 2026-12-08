# Day 52 — Operation TCP Port Shadow

A short defensive SOC lab inspired by Linux kernel CVE-2026-143532.

## Run
```bash
python3 scripts/assess_kernel_inventory.py
python3 -m unittest discover -s tests -v
cat output/assessment.json
```
Requires Python 3.9+; standard library only.

Reviews synthetic host inventory for kernels below published fixed releases, wildcard TCP listeners, shared local execution, and vendor advisory verification.

Safety: offline JSON analysis only. No sockets, port binding, kernel exploitation, system changes, or network traffic.
