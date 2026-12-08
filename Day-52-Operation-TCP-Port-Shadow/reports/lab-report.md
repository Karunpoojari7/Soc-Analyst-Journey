# Day 52 — Operation TCP Port Shadow

## Objective
Prioritize Linux hosts for CVE-2026-143532 remediation using synthetic asset inventory.

## Case summary
The Linux TCP flaw can allow an unprivileged local user/process to bind a TCP port used by another process and receive new traffic. It originated in Linux 4.11 in 2017. The kernel advisory lists CVSS 7.8 High, upstream fix v7.4-rc4, and stable fixes 6.1.194, 6.6.164, 6.12.121, 6.18.67 and 7.3.8.

## Scope
Offline JSON inventory assessment. No live kernel, sockets, services, network traffic, or exploit code.

## Conclusion
Prioritize hosts below their branch's published fixed release, then confirm package status with the distribution vendor. Version strings alone are insufficient for vendor kernels because fixes may be backported.
