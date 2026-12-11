# Analyst Notes — Day 55

## Case focus
CVE-2026-0342 is an improper SAML signature-validation flaw in PAN-OS. The vendor says an unauthenticated user may cause denial of service with a specially crafted SAML response or cause unauthorized requests from the firewall to internal services. Repeated attempts can reboot the firewall into maintenance mode.

## Exposure context
Applies to PA-Series and VM-Series firewalls and Panorama (virtual and M-Series) when a SAML Authentication Profile is configured and active. Cloud NGFW is not affected.

## Triage
1. Inventory PAN-OS and Panorama versions and whether an active SAML Authentication Profile exists.
2. Review the vendor advisory for exact fixed builds for the installed release.
3. Review SAML authentication and signature-validation logs.
4. Correlate unexpected firewall-originated internal requests with destination service logs.
5. Review reboot, crash and maintenance-mode events around suspicious SAML activity.
6. Restrict management interface and Captive Portal access to trusted internal IPs.
7. Preserve timestamps, device identifiers and relevant logs.

This lab is synthetic and does not validate a real device.
