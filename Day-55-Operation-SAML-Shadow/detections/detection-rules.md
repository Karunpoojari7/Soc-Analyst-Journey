# Detection Rules — PAN-OS SAML

| Rule | Indicator | SOC response |
|---|---|---|
| PAN-SAML-01 | SAML signature validation failure | Review SAML IdP metadata, signing certificate and authentication logs |
| PAN-SAML-02 | Signature validation unknown/unverified | Escalate for authentication-path validation |
| PAN-SAML-03 | Firewall initiates unexpected internal request | Correlate firewall, DNS, proxy and internal-service logs |
| PAN-SAML-04 | Repeated reboot or maintenance-mode transition | Correlate system health with SAML request timestamps |
| PAN-SAML-05 | Unusual admin access or configuration activity | Validate account, source, MFA and approved change record |

A failed SAML event alone does not prove successful exploitation. Correlate signals and confirm exposure against the vendor advisory.
