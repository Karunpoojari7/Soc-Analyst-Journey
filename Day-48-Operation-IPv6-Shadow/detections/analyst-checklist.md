# Defensive Analyst Checklist

- Inventory Linux distribution, kernel package build and update channel.
- Check vendor advisory/package status; distribution kernels may backport fixes.
- Determine whether IPv6 and Netfilter conntrack are in use.
- Review services protected only by host conntrack-based stateful rules.
- Examine available telemetry for unusual IPv6 fragments/extension-header chains; do not treat one packet as proof.
- Investigate any discrepancy between firewall/conntrack records and the service that received traffic.
- Preserve firewall, conntrack, packet-capture and service logs.
- Apply the vendor's fixed package. Consider disabling IPv6 only where it is not needed and after an approved change review.

The article provides no specific IoCs. Do not invent indicators or claim compromise from this checklist.
