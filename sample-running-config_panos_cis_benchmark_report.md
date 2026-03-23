# CIS Palo Alto Firewall 11 Benchmark — Assessment Report

| | |
|---|---|
| **Benchmark** | CIS Palo Alto Firewall 11 Benchmark v1.2.0 |
| **Framework** | CIS |
| **Target** | `sample-running-config.xml` |
| **Date** | 2026-03-23 16:52:32 UTC |
| **Source** | https://www.cisecurity.org/benchmark/palo_alto_networks |

---

## Executive Summary

| Metric | Value |
|--------|-------|
| Total Controls | 79 |
| Passed | 38 |
| Failed | 41 |
| Errors | 0 |
| Not Assessed (Manual) | 0 |
| **Compliance Rate** | **48.1%** |

### Findings by Severity

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 15 |
| Medium | 16 |
| Low | 1 |
| Info | 9 |

### Compliance by Section

| # | Section | Passed | Failed | Compliance |
|---|---------|--------|--------|------------|
| 1 | Device Setup | 17 | 9 | 65% |
| 2 | User Identification | 3 | 5 | 38% |
| 3 | High Availability | 3 | 0 | 100% |
| 4 | Dynamic Updates | 2 | 0 | 100% |
| 5 | Wildfire | 3 | 5 | 38% |
| 6 | Security Profiles | 9 | 16 | 36% |
| 7 | Security Policies | 0 | 4 | 0% |
| 8 | Decryption | 1 | 2 | 33% |

---

## Assessment Results by Section

### Device Setup

#### General Settings

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 1.1.1.1 | Syslog logging should be configured | L1 | PASS | — |
| 1.1.1.2 | SNMPv3 traps should be configured | L2 | FAIL | Medium |
| 1.1.2 | Ensure 'Login Banner' is set | L1 | PASS | — |
| 1.1.3 | Ensure 'Enable Log on High DP Load' is enabled | L1 | FAIL | Medium |

#### Management Interface Settings

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 1.2.1 | Ensure 'Permitted IP Addresses' is set to those necessary for device management | L1 | PASS | — |
| 1.2.2 | Ensure 'Permitted IP Addresses' is set for all management profiles where SSH, HTTPS, or SNMP is enabled | L1 | FAIL | High |
| 1.2.3 | Ensure HTTP and Telnet options are disabled for the management interface | L1 | PASS | — |
| 1.2.4 | Ensure HTTP and Telnet options are disabled for all management profiles | L1 | FAIL | High |
| 1.2.5 | Ensure valid certificate is set for browser-based administrator interface | L2 | FAIL | Medium |

#### Minimum Password Requirements

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 1.3.1 | Ensure 'Minimum Password Complexity' is enabled | L1 | PASS | — |
| 1.3.2 | Ensure 'Minimum Length' is greater than or equal to 12 | L1 | PASS | — |
| 1.3.3 | Ensure 'Minimum Uppercase Letters' is greater than or equal to 1 | L1 | PASS | — |
| 1.3.4 | Ensure 'Minimum Lowercase Letters' is greater than or equal to 1 | L1 | PASS | — |
| 1.3.5 | Ensure 'Minimum Numeric Letters' is greater than or equal to 1 | L1 | PASS | — |
| 1.3.6 | Ensure 'Minimum Special Characters' is greater than or equal to 1 | L1 | PASS | — |
| 1.3.7 | Ensure 'Required Password Change Period' is less than or equal to 90 days | L1 | FAIL | Medium |
| 1.3.8 | Ensure 'New Password Differs By Characters' is greater than or equal to 3 | L1 | FAIL | Medium |
| 1.3.9 | Ensure 'Prevent Password Reuse Limit' is set to 24 or more passwords | L1 | FAIL | Medium |
| 1.3.10 | Ensure 'Password Profiles' do not exist | L1 | PASS | — |

#### Authentication Settings (Device Mgmt)

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 1.4.1 | Ensure 'Idle timeout' is less than or equal to 10 minutes for device management | L1 | PASS | — |
| 1.4.2 | Ensure 'Failed Attempts' and 'Lockout Time' for Authentication Profile are properly configured | L1 | PASS | — |

#### SNMP Polling Settings

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 1.5.1 | Ensure 'V3' is selected for SNMP polling | L1 | PASS | — |

#### Device Services Settings

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 1.6.1 | Ensure 'Verify Update Server Identity' is enabled | L1 | FAIL | Medium |
| 1.6.2 | Ensure redundant NTP servers are configured appropriately | L1 | PASS | — |
| 1.6.3 | Ensure that the Certificate Securing Remote Access VPNs is Valid | L2 | PASS | — |

#### VPN Settings

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 1.7.1 | Enabling Post-Quantum (PQ) on IKEv2 VPNs | L2 | PASS | — |

### User Identification

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 2.1 | Ensure that IP addresses are mapped to usernames | L2 | FAIL | Medium |
| 2.2 | Ensure that WMI probing is disabled | L2 | PASS | — |
| 2.3 | Ensure that User-ID is only enabled for internal trusted interfaces | L1 | PASS | — |
| 2.4 | Ensure that 'Include/Exclude Networks' is used if User-ID is enabled | L1 | PASS | — |
| 2.5 | Ensure that the User-ID Agent has minimal permissions if User-ID is enabled | L1 | FAIL | Info |
| 2.6 | Ensure that the User-ID service account does not have interactive logon rights | L1 | FAIL | Info |
| 2.7 | Ensure remote access capabilities for the User-ID service account are forbidden. | L1 | FAIL | Info |
| 2.8 | Ensure that security policies restrict User-ID Agent traffic from crossing into untrusted zones | L1 | FAIL | Medium |

### High Availability

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 3.1 | Ensure a fully-synchronized High Availability peer is configured | L1 | PASS | — |
| 3.2 | Ensure 'High Availability' requires Link Monitoring and/or Path Monitoring | L1 | PASS | — |
| 3.3 | Ensure 'Passive Link State' and 'Preemptive' are configured appropriately | L1 | PASS | — |

### Dynamic Updates

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 4.1 | Ensure 'Antivirus Update Schedule' is set to download and install updates hourly | L1 | PASS | — |
| 4.2 | Ensure 'Applications and Threats Update Schedule' is set to download and install updates at daily or shorter intervals | L1 | PASS | — |

### Wildfire

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 5.1 | Ensure that WildFire file size upload limits are maximized | L1 | PASS | — |
| 5.2 | Ensure a WildFire Analysis profile is enabled for all security policies | L1 | FAIL | High |
| 5.3 | Ensure forwarding of decrypted content to WildFire is enabled | L1 | FAIL | High |
| 5.4 | Ensure all WildFire session information settings are enabled | L1 | PASS | — |
| 5.5 | Ensure alerts are enabled for malicious files detected by WildFire | L1 | FAIL | High |
| 5.6 | Ensure 'WildFire Update Schedule' is set to download and install updates in real-time | L1 | PASS | — |
| 5.7 | Choosing Wildfire public cloud region | L2 | FAIL | Low |
| 5.8 | Ensure that 'Inline Cloud Analysis' on Wildfire profiles is enabled | L1 | FAIL | Info |

### Security Profiles

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 6.1 | Ensure that antivirus profiles are set to reset-both on all decoders except 'imap' and 'pop3' | L1 | FAIL | High |
| 6.2 | Ensure a secure antivirus profile is applied to all relevant security policies | L1 | FAIL | High |
| 6.3 | Ensure an anti-spyware profile is configured to block on specified spyware severity levels, categories, and threats | L1 | PASS | — |
| 6.4 | Ensure DNS sinkholing is configured on all anti-spyware profiles in use | L1 | FAIL | High |
| 6.5 | Ensure a secure anti-spyware profile is applied to all security policies permitting traffic to the Internet | L1 | FAIL | High |
| 6.6 | Ensure a Vulnerability Protection Profile is set to block attacks against critical and high vulnerabilities, and set to default on medium, low, and informational vulnerabilities | L1 | PASS | — |
| 6.7 | Ensure a secure Vulnerability Protection Profile is applied to all security rules allowing traffic | L1 | FAIL | High |
| 6.8 | Ensure that PAN-DB URL Filtering is used | L1 | PASS | — |
| 6.9 | Ensure that URL Filtering uses the action of “block” or “override” on the URL categories | L1 | FAIL | High |
| 6.10 | Ensure that access to every URL is logged | L1 | FAIL | Medium |
| 6.11 | Ensure all HTTP Header Logging options are enabled | L1 | PASS | — |
| 6.12 | Ensure secure URL filtering is enabled for all security policies allowing traffic to the Internet | L1 | FAIL | Medium |
| 6.13 | Ensure alerting after a threshold of credit card or Social Security numbers is detected is enabled | L1 | PASS | — |
| 6.14 | Ensure a secure Data Filtering profile is applied to all security policies allowing traffic to or from the Internet | L1 | PASS | — |
| 6.15 | Ensure that a Zone Protection Profile with an enabled SYN Flood Action of SYN Cookies is attached to all untrusted zones | L1 | FAIL | High |
| 6.16 | Ensure that a Zone Protection Profile with tuned Flood Protection settings enabled for all flood types is attached to all untrusted zones | L2 | PASS | — |
| 6.17 | Ensure that all zones have Zone Protection Profiles with all Reconnaissance Protection settings enabled, tuned, and set to appropriate actions | L1 | PASS | — |
| 6.18 | Ensure all zones have Zone Protection Profiles that drop specially crafted packets | L1 | PASS | — |
| 6.19 | Ensure that User Credential Submission uses the action of “block” or “continue” on the URL categories | L1 | FAIL | Medium |
| 6.20 | Ensure that 'Wildfire Inline ML Action' on antivirus profiles are set to reset-both on all decoders except 'imap' and 'pop3' | L1 | FAIL | Medium |
| 6.21 | Ensure that 'Wildfire Inline ML' on antivirus profiles are set to enable for all file types | L1 | FAIL | Medium |
| 6.22 | Ensure that 'Inline Cloud Analysis' on Vulnerability Protection profiles are enabled if 'Advanced Threat Prevention' is available | L1 | FAIL | Info |
| 6.23 | Ensure that 'Cloud Inline Categorization' on URL Filtering profiles are enabled if 'Advanced Threat Prevention' is available | L1 | FAIL | Info |
| 6.24 | Ensure that 'Inline Cloud Analysis' on Anti-Spyware profiles are enabled if 'Advanced Threat Prevention' is available | L1 | FAIL | Info |
| 6.25 | Ensure that 'DNS Policies' is configured on Anti-Spyware profiles if 'DNS Security' license is available | L1 | FAIL | Info |

### Security Policies

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 7.1 | Ensure application security policies exist when allowing traffic from an untrusted zone to a more trusted zone | L2 | FAIL | High |
| 7.2 | Ensure 'Service setting of ANY' in a security policy allowing traffic does not exist | L1 | FAIL | High |
| 7.3 | Ensure 'Security Policy' denying any/all traffic to/from IP addresses on Trusted Threat Intelligence Sources Exists | L1 | FAIL | High |
| 7.4 | Ensure that logging is enabled on built-in default security policies | L1 | FAIL | Medium |

### Decryption

| Control | Title | Level | Status | Severity |
|---------|-------|-------|--------|----------|
| 8.1 | Ensure 'SSL Forward Proxy Policy' for traffic destined to the Internet is configured | L1 | PASS | — |
| 8.2 | Ensure 'SSL Inbound Inspection' is required for all untrusted traffic destined for servers using SSL or TLS | L1 | FAIL | Medium |
| 8.3 | Ensure that the Certificate used for Decryption is Trusted | L2 | FAIL | Info |

---

## Detailed Findings & Remediation

The following controls require attention. Each card includes the evidence found in the configuration and step-by-step remediation instructions.

### Device Setup

#### 1.1.1.2 — SNMPv3 traps should be configured

| | |
|---|---|
| **Control ID** | 1.1.1.2 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 2 |
| **Section** | Device Setup > General Settings |
| **Assessment** | Automated |

**Description:**
SNMP v3 can be used for remote logging, and is the recommended protocol in higher security situations as it fully supports encryption of logs.

**Rationale:**
Sending all system logs to a remote host is recommended to provide protected, long term storage and archiving. This also places a copy of the logs beyond the reach of an attacker who has compromised the device.

**Evidence Found:**
```
non_v3_profiles=['snmp-trap-profile']
```

**Detail:**
SNMP trap profiles not using V3: snmp-trap-profile.

**Remediation:**
Navigate to Device > Log Settings. For each log type, add an SNMP entry and attach a valid SNMPv3 Server Profile.

**Audit Procedure:**
Navigate to Device > Log Settings. Verify that each log type has at least one SNMP entry corresponding to an SNMPv3 Server Profile.

**Default Value:** Not Configured

---

#### 1.1.3 — Ensure 'Enable Log on High DP Load' is enabled

| | |
|---|---|
| **Control ID** | 1.1.3 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 1 |
| **Section** | Device Setup > General Settings |
| **Assessment** | Automated |

**Description:**
Enable the option 'Enable Log on High DP Load' feature. When this option is selected, a
system log entry is created when the device’s packet processing load reaches 100%
utilization.

**Rationale:**
When the device’s packet processing load reaches 100%, a degradation in the
availability of services accessed through the device can occur. Logging this event can
help with troubleshooting system performance.

**Evidence Found:**
```
enable-log-high-dp-load: ''
```

**Detail:**
When packet processing reaches 100% utilization, a system log entry should be created. This setting is not enabled.

**Remediation:**
Navigate to Device > Setup > Management > Logging and Reporting Settings
> Log Export and Reporting.
Set the Enable Log on High DP Load box to checked.

**Audit Procedure:**
Navigate to Device > Setup > Management > Logging and Reporting Settings
> Log Export and Reporting.
Verify Enable Log on High DP Load is checked.

**Impact:**
Sustained attacks, especially volumetric DOS and DDOS attacks will often affect CPU
utilization. This setting will generate an event that is easily monitored for and alerted on.
While setting CPU utilization watermarks in a Network Management System is a
standard practice, this setting does not depe

**Default Value:** Not enabled

---

#### 1.2.2 — Ensure 'Permitted IP Addresses' is set for all management profiles where SSH, HTTPS, or SNMP is enabled

| | |
|---|---|
| **Control ID** | 1.2.2 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Device Setup > Management Interface Settings |
| **Assessment** | Manual |

**Description:**
For all management profiles, only the IP addresses required for device management
should be specified.

**Rationale:**
If a Permitted IP Addresses list is either not specified or is too broad, an attacker may
gain the ability to attempt management access from unintended locations, such as the
Internet. The “Ensure 'Security Policy' denying any/all traffic exists at the bottom of the
security policies ruleset” recommendation in this benchmark can provide additional
protection by requiring a security policy specifically allowing device management
access.
Audit:
Navigate to Network > Network Profiles > Interface Ma

**Evidence Found:**
```
profiles_without_permitted_ips=['insecure-mgmt']
```

**Detail:**
Profiles without IP restrictions: insecure-mgmt.

**Remediation:**
Navigate to Network > Network Profiles > Interface Management.
In each profile, for each of the target protocols (SNMP, HTTPS, SSH), set Permitted
IP Addresses to only include those necessary for device management. If no profile
exists, create one that has these options set.

**Audit Procedure:**
Navigate to Network > Network Profiles > Interface Management.
In each profile, for each of the target protocols (SNMP, HTTPS, SSH), verify that
Permitted IP Addresses is limited to those necessary for device management.

**Default Value:** Not enabled

---

#### 1.2.4 — Ensure HTTP and Telnet options are disabled for all management profiles

| | |
|---|---|
| **Control ID** | 1.2.4 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Device Setup > Management Interface Settings |
| **Assessment** | Manual |

**Description:**
HTTP and Telnet options should not be enabled for device management.

**Rationale:**
Management access over cleartext services such as HTTP or Telnet could result in a
compromise of administrator credentials and other sensitive information related to
device management.
Audit:
Navigate to Network > Network Profiles > Interface Management. For each
Interface Management profile verify that the HTTP and Telnet options are both
unchecked.
Remediation:
Navigate to Network > Network Profiles > Interface Management. For each
Profile, set the HTTP and Telnet boxes to unchecked.
Reference

**Evidence Found:**
```
insecure_profiles=['insecure-mgmt']
```

**Detail:**
Cleartext protocols on profiles: insecure-mgmt.

**Remediation:**
Navigate to Network > Network Profiles > Interface Management. For each
Profile, set the HTTP and Telnet boxes to unchecked.

**Audit Procedure:**
Navigate to Network > Network Profiles > Interface Management. For each
Interface Management profile verify that the HTTP and Telnet options are both
unchecked.

---

#### 1.2.5 — Ensure valid certificate is set for browser-based administrator interface

| | |
|---|---|
| **Control ID** | 1.2.5 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 2 |
| **Section** | Device Setup > Management Interface Settings |
| **Assessment** | Manual |

**Description:**
In most cases, a browser HTTPS interface is used to administer the Palo Alto
appliance. The certificate used to secure this session should satisfy the following
criteria:
1. A valid certificate from a trusted source should be used. While a certificate from a
trusted Public Certificate Authority is certainly valid, one from a trusted Private
Certificate Authority is absolutely acceptable for this purpose.
2. The certificate should have a valid date. It should not have a "to" date in the past
(it

**Rationale:**
If a certificate that is self-signed, expired, or otherwise invalid is used for the browser
HTTPS interface, administrators in most cases will not be able to tell if their session is
being eavesdropped on or injected into by a "Man in the Middle" attack.

**Detail:**
Using the default self-signed certificate. CIS L2 requires a trusted certificate.

**Remediation:**
Create or acquire a certificate that meets the stated criteria and set it:
Navigate to Device > Certificate Management > Certificates
Import an appropriate Certificate for your administrative session, from a trusted
Certificate Authority.
Navigate to Device > Certificate Management > SSL/TLS Service Profile
Choose or import the certificate you want to use for the web based administrative
session.
Navigate to Device > Setup > Management > General Settings > SSL/TLS
Service Profile
Choose the Service Profile that you have configured

**Audit Procedure:**
Verify that the certificate used to secure HTTPS sessions meets the criteria by
reviewing the appropriate certificate:
Navigate to Device > Certificate Management > Certificates
Verify that this Certificate is properly applied to the Management Interface:
Navigate to Device > Setup > Management > General Settings > SSL/TLS
Service Profile

**Impact:**
If the default self-signed certificate is used, an administrator will not be able to clearly
tell if their HTTPS session is being hijacked or not. Using a trusted certificate ensures
that the session is both encrypted and trusted.

**Default Value:** A self-signed certificate is installed by default for the administrative interface.

---

#### 1.3.7 — Ensure 'Required Password Change Period' is less than or equal to 90 days

| | |
|---|---|
| **Control ID** | 1.3.7 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 1 |
| **Section** | Device Setup > Minimum Password Requirements |
| **Assessment** | Automated |

**Description:**
This defines how long a user can use a password before it expires.

**Rationale:**
The longer a password exists, the higher the likelihood that it will be compromised by a
brute force attack, by an attacker gaining general knowledge about the user and
guessing the password, or by the user sharing the password.

**Evidence Found:**
```
expiration_period=None
```

**Detail:**
CIS requires password change period <= 90 days. Current setting: None.

**Remediation:**
Navigate to Device > Setup > Management > Minimum Password Complexity.
Set Required Password Change Period (days) to less than or equal to 90

**Audit Procedure:**
Navigate to Device > Setup > Management > Minimum Password Complexity.
Verify Required Password Change Period (days) is less than or equal to 90

**Impact:**
Failure to change administrative passwords can result in a slow "creep" of people who
have access. Especially in a situation with high staff turnover (for instance, in a NOC or
SOC situation), administrative passwords need to be changed frequently.
Administrative credentials should not be shared acr

**Default Value:** Not enabled.

---

#### 1.3.8 — Ensure 'New Password Differs By Characters' is greater than or equal to 3

| | |
|---|---|
| **Control ID** | 1.3.8 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 1 |
| **Section** | Device Setup > Minimum Password Requirements |
| **Assessment** | Automated |

**Description:**
This checks all new passwords to ensure that they differ by at least three characters
from the previous password.

**Rationale:**
This is one of several settings that, when taken together, ensure that passwords are
sufficiently complex as to thwart brute force and dictionary attacks.

**Evidence Found:**
```
new_password_differs_by=None
```

**Detail:**
CIS requires new passwords differ by >= 3 characters. Current setting: None.

**Remediation:**
Navigate to Device > Setup > Management > Minimum Password Complexity
Set New Password Differs By Characters to 3 or more

**Audit Procedure:**
Navigate to Device > Setup > Management > Minimum Password Complexity
Verify New Password Differs By Characters is set to greater than or equal to 3

**Impact:**
This prevents the use of passwords that fall into a predictable pattern. Especially in
situations that involve staff turnover, having a pattern to password changes should be
avoided.

**Default Value:** Not enabled.

---

#### 1.3.9 — Ensure 'Prevent Password Reuse Limit' is set to 24 or more passwords

| | |
|---|---|
| **Control ID** | 1.3.9 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 1 |
| **Section** | Device Setup > Minimum Password Requirements |
| **Assessment** | Automated |

**Description:**
This determines the number of unique passwords that have to be most recently used for
a user account before a previous password can be reused.

**Rationale:**
The longer a user uses the same password, the greater the chance that an attacker can
determine the password through brute force attacks. Also, any accounts that may have
been compromised will remain exploitable for as long as the password is left
unchanged. If password changes are required but password reuse is not prevented, or if
users continually reuse a small number of passwords, the effectiveness of a good
password policy is greatly reduced. While current guidance emphasizes password
lengt

**Evidence Found:**
```
password_history_count=5
```

**Detail:**
CIS requires password history count >= 24. Current setting: 5.

**Remediation:**
Navigate to Device > Setup > Management > Minimum Password Complexity.
Set Prevent Password Reuse Limit to greater than or equal to 24

**Audit Procedure:**
Navigate to Device > Setup > Management > Minimum Password Complexity.
Verify Prevent Password Reuse Limit is greater than or equal to 24

**Default Value:** Not enabled.

---

#### 1.6.1 — Ensure 'Verify Update Server Identity' is enabled

| | |
|---|---|
| **Control ID** | 1.6.1 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 1 |
| **Section** | Device Setup > Device Services Settings |
| **Assessment** | Automated |

**Description:**
This setting determines whether or not the identity of the update server must be verified
before performing an update session. Note that if an SSL Forward Proxy is configured
to intercept the update session, this option may need to be disabled (because the SSL
Certificate will not match).

**Rationale:**
Verifying the update server identity before package download ensures the packages
originate from a trusted source. Without this, it is possible to receive and install an
update from a malicious source.

**Evidence Found:**
```
verify_update_server=''
```

**Detail:**
Without update server identity verification, the device is vulnerable to evilgrade-style attacks from a compromised DNS.

**Remediation:**
Navigate to Device > Setup > Services > Services.
Set the Verify Update Server Identity box to checked.

**Audit Procedure:**
Navigate to Device > Setup > Services > Services.
Verify that the Verify Update Server Identity box is checked.

**Impact:**
This setting protects the device from an "evilgrade" attack, where a successful DNS
attack can redirect the firewall to an attacker-controlled update server, which can then
serve a modified update.

**Default Value:** Not configured

---

### User Identification

#### 2.1 — Ensure that IP addresses are mapped to usernames

| | |
|---|---|
| **Control ID** | 2.1 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 2 |
| **Section** | User Identification |
| **Assessment** | Automated |

**Description:**
Configure appropriate settings to map IP addresses to usernames. Mapping userids to
IP addresses is what permits the firewall to create rules based on userids and groups
rather than IP addresses and subnets, as well as log events by userids rather than IP
addresses or DNS names. The specifics of how to achieve IP-to-username mapping is
highly dependent on the environment. It can be enabled by integrating the firewall with a
domain controller, Exchange server, captive portal, Terminal Server, Use

**Rationale:**
Understanding which user is involved in a security incident allows appropriate personnel
to move quickly between the detection and reaction phases of incident response. In
environments with either short DHCP lease times, or where users may move frequently
between systems, the ability to analyze or report, or alert on events based on user
accounts or user groups is a tremendous advantage. For forensics tasks when DHCP
lease information may not be available, the Source User information may be the

**Detail:**
CIS L2 requires IP-to-username mapping for user-based policy and forensics.

**Remediation:**
To Set User-ID Agents:
Navigate to Device > User Identification > User-ID Agents
Set the Name, IP Address and Port of the User-ID Agent`
Enable User Identification for each monitored zone that will have user accounts:
Navigate to Network > Zone, for each relevant zone enable User
Identification
To Set Terminal Services Agents:
Navigate to Device > Terminal Services Agents Set the Name, IP Address and
Port of the Terminal Services Agent
Enable User Identification for each monitored zone that will have Terminal Servers:
Navigate to Network > Zone, enable User Identification

**Audit Procedure:**
To validate if this recommendation has been met, look at the Source User column in
the URL Filtering or Traffic logs (Monitor > Logs > URL Filtering and Logs >
Traffic Logs, respectively.)
User traffic originating from a trusted zone should identify a username.

---

#### 2.5 — Ensure that the User-ID Agent has minimal permissions if User-ID is enabled

| | |
|---|---|
| **Control ID** | 2.5 |
| **Status** | FAIL |
| **Severity** | Info |
| **Level** | Level 1 |
| **Section** | User Identification |
| **Assessment** | Manual |

**Description:**
If the integrated (on-device) User-ID Agent is utilized, the Active Directory account for
the agent should only be a member of the Event Log Readers group, Distributed COM
Users group, and Domain Users group. If the Windows User-ID agent is utilized, the
Active Directory account for the agent should only be a member of the Event Log
Readers group, Server Operators group, and Domain Users group.

**Rationale:**
As a principle of least privilege, user accounts should have only minimum necessary
permissions. If an attacker compromises a User-ID service account with domain admin
rights, the organization is at far greater risk than if the service account were only
granted minimum rights.

**Detail:**
CIS requires the User-ID service account to be a member of only Event Log Readers, Distributed COM Users, and Domain Users. This must be verified in Active Directory.

**Remediation:**
Navigate to Active Directory Users and Computers.
Set the service account for the User-ID agent so that it is only a member of the Event
Log Readers, Distributed COM Users, and Domain Users (for the integrated, on-device
User-ID agent) or the Event Log Readers, Server Operators, and Domain Users groups
(for the Windows User-ID agent.)

**Audit Procedure:**
Navigate to Active Directory Users and Computers for the Active Directory under
consideration.
Verify that the service account for the User-ID agent is not a member of any groups
other than Event Log Readers, Distributed COM Users, and Domain Users (for the
integrated, on-device User-ID agent) or Event Log Readers, Server Operators, and
Domain Users (for the Windows User-ID agent.)

**Impact:**
Using accounts with full administrative privileges when those rights are not required is
always a bad idea. This is particularly true for service accounts of this type, which in
many organizations do not see strong passwords or frequent password changes. In
addition, service passwords are stored in

**Default Value:** Not configured

---

#### 2.6 — Ensure that the User-ID service account does not have interactive logon rights

| | |
|---|---|
| **Control ID** | 2.6 |
| **Status** | FAIL |
| **Severity** | Info |
| **Level** | Level 1 |
| **Section** | User Identification |
| **Assessment** | Automated |

**Description:**
Restrict the User-ID service account from interactively logging on to systems in the
Active Directory domain.

**Rationale:**
In the event of a compromised User-ID service account, restricting interactive logins
forbids the attacker from utilizing services such as RDP against computers in the Active
Directory domain of the organization. This reduces the impact of a User-ID service
account compromise.
Audit:
Navigate to Active Directory Group Policies.
Verify that Group Policies restricts the interactive logon privilege for the User-ID service
account.
or
Navigate to Active Directory Managed Service Accounts.
Verify tha

**Detail:**
CIS requires the User-ID service account to be restricted from interactive logon. Verify via Active Directory Group Policy or Managed Service Accounts.

**Remediation:**
Navigate to Active Directory Group Policies.
Set Group Policies to restrict the interactive logon privilege for the User-ID service
account.
or
Navigate to Active Directory Managed Service Accounts.
Set Managed Service Accounts to restrict the interactive logon privilege for the User-ID
service account.

**Audit Procedure:**
Navigate to Active Directory Group Policies.
Verify that Group Policies restricts the interactive logon privilege for the User-ID service
account.
or
Navigate to Active Directory Managed Service Accounts.
Verify that Managed Service Accounts restricts the interactive logon privilege for the
User-ID service account.

**Default Value:** Not configured

---

#### 2.7 — Ensure remote access capabilities for the User-ID service account are forbidden.

| | |
|---|---|
| **Control ID** | 2.7 |
| **Status** | FAIL |
| **Severity** | Info |
| **Level** | Level 1 |
| **Section** | User Identification |
| **Assessment** | Manual |

**Description:**
Restrict the User-ID service account’s ability to gain remote access into the
organization. This capability could be made available through a variety of technologies,
such as VPN, Citrix GoToMyPC, or TeamViewer. Remote services that integrate
authentication with the organization’s Active Directory may unintentionally allow the
User-ID service account to gain remote access.

**Rationale:**
In the event of a compromised User-ID service account, restricting the account’s ability
to remotely access resources within the organization’s internal network reduces the
impact of a service account compromise.
Audit:
Auditing is operating-system dependent. For instance, in Windows Active Directory, this
account should not be included in any group that grants the account access to VPN or
Wireless access. In addition, domain administrative accounts should not have remote
desktop (RDP) access to

**Detail:**
CIS requires the User-ID service account to have no VPN, RDP, or remote access capability. Verify in Active Directory and VPN/remote access systems.

**Remediation:**
Remove this account from all groups that might grant remote access to the network, or
to any network services or hosts. Remediation is operating-system dependent. For
instance, in Windows Active Directory, this account should be removed from any group
that grants the account access to VPN or Wireless access. In addition, domain
administrative accounts by default have remote desktop (RDP) access to all domain
member workstations - this should be explicitly denied for this account.

**Audit Procedure:**
Auditing is operating-system dependent. For instance, in Windows Active Directory, this
account should not be included in any group that grants the account access to VPN or
Wireless access. In addition, domain administrative accounts should not have remote
desktop (RDP) access to all domain member workstations.

**Default Value:** Not configured

---

#### 2.8 — Ensure that security policies restrict User-ID Agent traffic from crossing into untrusted zones

| | |
|---|---|
| **Control ID** | 2.8 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 1 |
| **Section** | User Identification |
| **Assessment** | Automated |

**Description:**
Create security policies to deny Palo Alto User-ID traffic originating from the interface
configured for the UID Agent service that are destined to any untrusted zone.

**Rationale:**
If User-ID and WMI probes are sent to untrusted zones, the risk of privileged information
disclosure exists. The information disclosed can include the User-ID Agent service
account name, domain name, and encrypted password hashes sent in User-ID and
WMI probes. To prevent this exposure, msrpc traffic originating from the firewall to
untrusted networks should be explicitly denied. This security policy should be in effect
even for environments not currently using WMI probing to help guard against

**Detail:**
CIS requires a deny rule for msrpc from the UID Agent interface to all untrusted zones.

**Remediation:**
Navigate to Device > Setup > Services > Services Features > Service Route
Configuration > Customize.
Click on the protocol in use (IPv4 and/or IPv6).
Click UID Agent.
Click on the address object for the UID Agent's IP address.
Set SOURCE/NAME to 'Deny msrpc to untrusted'.
Set SOURCE/ZONE to 'INSIDE'.
Set SOURCE/Address to the Address object for the UID Agent.
Set DESTINATION/ZONE to 'GUEST' and 'OUTSIDE'.
Set DESTINATION/Address to 'any'.
Set DESTINATION/Application to 'msrpc'.
Set DESTINATION/Service to 'application-default'.
Set DESTINATION/Action to 'Block' (red circle with diagonal line).

**Audit Procedure:**
Navigate to Device > Setup > Services > Services Features > Service Route
Configuration > Customize.
Click on the protocol in use (IPv4 and/or IPv6).
Click UID Agent.
Click on the address object for the UID Agent's IP address.
Verify SOURCE/NAME is set to 'Deny msrpc to untrusted'.
Verify SOURCE/ZONE is set to 'INSIDE'.
Verify SOURCE/Address is set to the Address object for the UID Agent.
Verify DESTINATION/ZONE is set to 'GUEST' and 'OUTSIDE'.
Verify DESTINATION/Address is set to 'any'.
Verify DESTINATION/Application is set to 'msrpc'.
Verify DESTINATION/Service is set to 'application-default'.
Verify DESTINATION/Action is set to 'Block' (red circle with diagonal line).

---

### Wildfire

#### 5.2 — Ensure a WildFire Analysis profile is enabled for all security policies

| | |
|---|---|
| **Control ID** | 5.2 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Wildfire |
| **Assessment** | Automated |

**Description:**
Ensure that all files traversing the firewall are inspected by WildFire by setting a Wildfire
file blocking profile on all security policies.

**Rationale:**
Traffic matching security policies that do not include a WildFire file blocking profile will
not utilize WildFire for file analysis. Wildfire analysis is one of the key security measures
available on this platform. Without Wildfire analysis enabled, inbound malware can only
be analyzed by signature - which industry wide is roughly 40-60% effective. In a
targeted attack, the success of signature-based-only analysis drops even further.
Audit:
To verify WildFire Analysis Profile:
• Navigate to Obje

**Evidence Found:**
```
rules_without_wildfire=['any-any-permit']
```

**Detail:**
The following allow rules have no WildFire Analysis profile: any-any-permit.

**Remediation:**
To Set File Blocking Profile:
• Navigate to Objects > Security Profiles > WildFire Analysis Profile.
• Create a WildFire profile that has 'Application Any', 'File Types Any', and
'Direction Both'
To Set WildFire Analysis Rules:
• Navigate to Policies > Security.
• For each Security Policy Rule where the action is "Allow", Navigate to Actions >
Profile Setting > WildFire Analysis and set a WildFire Analysis profile.
Group Profiles can also be used. To take this approach:
• Navigate to Objects > Security Profile Groups. Create a Security Profile
Group, and ensure that (among other settings) the Wildfire Analysis
Profile is set to the created profile.
• Navigate to Policies > Security. For each Security Policy Rule where the
action is "Allow", Navigate to Actions > Profile Setting. Modify the Profile
Type to Group, and set the Group Profile to the created Security Profile Group.

**Audit Procedure:**
To verify WildFire Analysis Profile:
• Navigate to Objects > Security Profiles > WildFire Analysis Profile
verify that a profile exists.
To verify File Blocking Rules:
• For each Security Policy were the action is set to Allow, edit the Rule and
navigate to Actions > Profile Setting. Ensure that the WildFire
Analysis is set to Allow and verify that a profile is set.
If Group Profiles are used:
• Navigate to Policies > Security
• For each Security Policy were the action is set to Allow, edit the Rule and
navigate to Actions > Profile Setting. Ensure that the Profile Type is set
to Group.
• Navigate to Objects > Security Profile Groups. Open the Security Profile Group
used above, and ensure that the Wildfire Analysis Profile is set.

**Default Value:** Not Configured

---

#### 5.3 — Ensure forwarding of decrypted content to WildFire is enabled

| | |
|---|---|
| **Control ID** | 5.3 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Wildfire |
| **Assessment** | Automated |

**Description:**
Allow the firewall to forward decrypted content to WildFire. Note that SSL Forward-Proxy must also be enabled and configured for this setting to take effect on inside-to-outside traffic flows.

**Rationale:**
As encrypted Internet traffic continues to proliferate, WildFire becomes less effective unless it can inspect decrypted content.

**Evidence Found:**
```
allow_forward_decrypted_content=''
```

**Detail:**
Without decrypted content forwarding, WildFire cannot analyze encrypted traffic (70-80% of all traffic).

**Remediation:**
Navigate to Device > Setup > Content-ID. Check "Allow forwarding of decrypted content to WildFire".

**Audit Procedure:**
Navigate to Device > Setup > Content-ID. Verify that "Allow forwarding of decrypted content to WildFire" is checked.

**Default Value:** Not Configured

---

#### 5.5 — Ensure alerts are enabled for malicious files detected by WildFire

| | |
|---|---|
| **Control ID** | 5.5 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Wildfire |
| **Assessment** | Automated |

**Description:**
Configure WildFire to send an alert when a malicious or greyware file is detected. This
alert could be sent by whichever means is preferable, including email, SNMP trap, or
syslog message.
Alternatively, configure the WildFire cloud to generate alerts for malicious files. The
cloud can generate alerts in addition to or instead of the local WildFire implementation.
Note that the destination email address of alerts configured in the WildFire cloud portal
is tied to the logged in account, and canno

**Rationale:**
WildFire analyzes files that have already been downloaded and possibly executed. A
WildFire verdict of malicious indicates that a computer could already be infected. In
addition, because WildFire only analyzes files it has not already seen that were not
flagged by the firewall’s antivirus filter, files deemed malicious by WildFire are more
likely to evade detection by desktop antivirus products.
Audit:
Navigate to Objects > Log Forwarding.
Verify that the WildFire log type is configured to gener

**Detail:**
CIS requires alerts when WildFire detects malicious or greyware files.

**Remediation:**
From GUI, configure some combination of the following Server Profiles:
Configure the Email Server: Select Device > Server Profiles > Email Click Add
Enter a name for the Profile. Select the virtual system from the Location drop down
menu (if applicable) Click Add
Configure the Syslog Server: Select Device > Server Profiles > Syslog > Add
Enter Name, Display Name, Syslog Server, Transport, Port, Format,
Facility Click OK Click Commit to save the configuration
Configure the SMTP Server: Select Device > Server Profiles > Email Select
Add, Name, Display Name, From, To, Additional Recipients, Gateway IP
or Hostname Click OK Click Commit to save the configuration
Navigate to Objects, Log Forwarding Choose Add, set the log type to "wildfire", add
the filter "(verdict neq benign)", then add log destinations for SNMP, Syslog, Email or
HTTP as required.

**Audit Procedure:**
Navigate to Objects > Log Forwarding.
Verify that the WildFire log type is configured to generate alerts using the desired
alerting mechanism(s).

**Default Value:** Not Configured

---

#### 5.7 — Choosing Wildfire public cloud region

| | |
|---|---|
| **Control ID** | 5.7 |
| **Status** | FAIL |
| **Severity** | Low |
| **Level** | Level 2 |
| **Section** | Wildfire |
| **Assessment** | Manual |

**Description:**
By default, all relevant files are uploaded to Wildfire datacenter located in US. Palo Alto
Networks has been adding more WildFire regional clouds around the world. From
having just 3 regional clouds back in PanOS 8.x, now to more than 10 regional clouds
all over the world.

**Rationale:**
Depending on regulations, files is only allowed to be uploaded to local country / region.
Besides, uploading to local country or even nearest country decreases file uploading
speed.
Refer to the available regions in the references below.

**Evidence Found:**
```
cloud_server=wildfire.paloaltonetworks.com
```

**Detail:**
Consider using a regional WildFire cloud for compliance and latency reasons.

**Remediation:**
Navigate to Device > Setup > WildFire.
Navigate to the General Settings sections.
Click the General Settings edit icon.
Change the WildFire Public Cloud to your appropriate region.

**Audit Procedure:**
Navigate to Device > Setup > WildFire.
Navigate to the General Settings sections.
Verify that WildFire Public Cloud is set to your appropriate region.

**Impact:**
With default values, all relevant files are uploaded to wildfire.paloaltonetworks.com
which is located in US.

**Default Value:** wildfire.paloaltonetworks.com

---

#### 5.8 — Ensure that 'Inline Cloud Analysis' on Wildfire profiles is enabled

| | |
|---|---|
| **Control ID** | 5.8 |
| **Status** | FAIL |
| **Severity** | Info |
| **Level** | Level 1 |
| **Section** | Wildfire |
| **Assessment** | Manual |

**Description:**
Enable 'Advanced WildFire Inline Cloud Analysis' on Wildfire profiles and forward PE
files for analysis. Palo Alto Networks Advanced WildFire operates a series of cloud-
based ML detection engines that provide inline analysis of PE (portable executable) files
traversing your network to detect and prevent advanced malware in real-time.

**Rationale:**
Advanced WildFire Inline Cloud Analysis uses a lightweight forwarding mechanism on
the firewall to minimize performance impact. The cloud-based ML models are updated
seamlessly, to address the ever-changing threat landscape without requiring content
updates or feature release support.
Advanced WildFire Inline Cloud Analysis is enabled and configured through the WildFire
Analysis profile and requires PAN-OS 11.1 or later with an active Advanced WildFire
license.
As of PAN-OS 11.1, only PE file ty

**Detail:**
CIS requires Inline Cloud Analysis to be enabled on WildFire profiles. This requires an Advanced WildFire license and PAN-OS 11.1+.

**Remediation:**
Navigate to Objects > Security Profiles > Wildfire
On relevant Wildfire profile, checked Enable cloud inline analysis box.
On Inline cloud analysis tab, configure a rule to forward files with the following
settings:
• Application set to Any
• File Type set to PE
• Direction set to Both
• Action set to Block

**Audit Procedure:**
Navigate to Objects > Security Profiles > Wildfire
Verify that Wildfire profiles has Enable cloud inline analysis checked.
On Inline cloud analysis tab, verify that there is a rule to forward files with the
following settings:
• Application set to Any
• File Type set to PE
• Direction set to Both
• Action set to Block

**Default Value:** Not Configured

---

### Security Profiles

#### 6.1 — Ensure that antivirus profiles are set to reset-both on all decoders except 'imap' and 'pop3'

| | |
|---|---|
| **Control ID** | 6.1 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Automated |

**Description:**
Configure antivirus profiles to a value of 'reset-both' for all decoders except imap and
pop3 under both Action and WildFire Action. If required by the organization's email
implementation, configure imap and pop3 decoders to 'alert' under both Action and
WildFire Action.

**Rationale:**
Antivirus signatures produce low false positives. By blocking any detected malware
through the specified decoders, the threat of malware propagation through the firewall is
greatly reduced. It is recommended to mitigate malware found in pop3 and imap
through a dedicated antivirus gateway. Due to the nature of the pop3 and imap
protocols, the firewall is not able to block only a single email message containing
malware. Instead, the entire session would be terminated, potentially affecting benign

**Evidence Found:**
```
issues=['weak-av/http: action=alert', 'weak-av/http: wildfire_action=alert']
```

**Detail:**
Decoders with incorrect actions: weak-av/http: action=alert; weak-av/http: wildfire_action=alert

**Remediation:**
Navigate to Objects > Security Profiles > Antivirus.
Set antivirus profiles to have all decoders set to reset-both for both Action and
Wildfire Action. If imap and pop3 are required in the organization, set the imap and
pop3 decoders to alert for both Action and Wildfire Action.

**Audit Procedure:**
Navigate to Objects > Security Profiles > Antivirus
Verify that antivirus profiles have all decoders set to reset-both for both Action and
Wildfire Action. If imap and pop3 are required in the organization, verify that the
imap and pop3 decoders are set to alert for both Action and Wildfire Action.

**Default Value:** Not Configured

---

#### 6.2 — Ensure a secure antivirus profile is applied to all relevant security policies

| | |
|---|---|
| **Control ID** | 6.2 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Manual |

**Description:**
Create a secure antivirus profile and apply it to all security policies that could pass
HTTP, SMTP, IMAP, POP3, FTP, or SMB traffic. The antivirus profile may be applied to
the security policies directly or through a profile group.

**Rationale:**
By applying a secure antivirus profile to all applicable traffic, the threat of malware
propagation through the firewall is greatly reduced. Without an antivirus profile assigned
to any potential hostile zone, the first protection in the path against malware is removed,
leaving in most cases only the desktop endpoint protection application to detect and
remediate any potential malware.

**Evidence Found:**
```
rules=['any-any-permit']
```

**Detail:**
Rules without AV profile: any-any-permit.

**Remediation:**
Navigate to Policies > Security . For each policy, navigate to [Policy Name] >
Actions
Set an Antivirus profile or a Profile Group containing an AV profile for each
security policy passing traffic - regardless of protocol.

**Audit Procedure:**
Navigate to Policies > Security . For each policy, navigate to [Policy Name] >
Actions Verify there is a secure Antivirus profile applied to all security policies
passing traffic - regardless of protocol. This can be set by Profiles or by Profile Group.

**Impact:**
Not having an AV Profile on a Security Policy allows signature-based malware to transit
the security boundary without blocks or alerts. In most cases this leaves only the
Endpoint Security application to block or alert malware.

**Default Value:** No Antivirus Profiles are enabled on any default or new Security Policy

---

#### 6.4 — Ensure DNS sinkholing is configured on all anti-spyware profiles in use

| | |
|---|---|
| **Control ID** | 6.4 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Automated |

**Description:**
Configure DNS sinkholing for all anti-spyware profiles in use. All internal requests to the
selected sinkhole IP address must traverse the firewall. Any device attempting to
communicate with the DNS sinkhole IP address should be considered infected.

**Rationale:**
DNS sinkholing helps to identify infected clients by spoofing DNS responses for
malware domain queries. Without sinkholing, the DNS server itself may be seen as
infected, while the truly infected device remains unidentified. In addition, sinkholing also
ensures that DNS queries that might be indicators of compromise do not transit the
internet, where they could be potentially used to negatively impact the "ip reputation" of
the organization's internet network subnets.
Audit:
Navigate to Objects

**Evidence Found:**
```
profiles_without_sinkhole=['default']
```

**Detail:**
Profiles without sinkholing: default.

**Remediation:**
Navigate to Objects > Security Profiles > Anti-Spyware.
Within the each anti-spyware profile, under its DNS Policies tab, set the Signature
Source List: default-paloalto-dns should have as its Policy Action set to
sinkhole If licensed, the DNS Security should have as its Policy Action set to
sinkhole
Verify the 'Sinkhole IPv4' IP address is correct. This should be set to
sinkhole.paloaltnetworks.com, or if an internal host is set then that host IP or
FQDN should be in that field
Verify the 'Sinkhole IPv6' IP address is correct. This should be set to IPv6 Loopback
IP (::1), or if an internal DNS Sinkhole host is set then that host IP or FQDN should
be in that field
Navigate to Policies > Security Policies For each outbound security Policy, in
the Actions tab, set the Anti-Spyware setting to include the Spyware Profile created,
either explicitly or as a Group Profile

**Audit Procedure:**
Navigate to Objects > Security Profiles > Anti-Spyware.
Within the each anti-spyware profile, under its DNS Policies tab, verify the Signature
Source List: default-paloalto-dns should have as its Policy Action set to
sinkhole If licensed, the DNS Security should have as its Policy Action set to
sinkhole
Verify the 'Sinkhole IPv4' IP address is correct. This should be set to
sinkhole.paloaltnetworks.com, or if an internal host is set then that host IP or
FQDN should be in that field
Verify the 'Sinkhole IPv6' IP address is correct. This should be set to IPv6 Loopback
IP (::1), or if an internal DNS Sinkhole host is set then that host IP or FQDN should
be in that field
Navigate to Policies > Security Policies For each outbound security Policy, in
the Actions tab, verify that the Anti-Spyware setting includes the Spyware Profile
created, either explicitly or as a Group Profile
To verify correct operation of DNS Security, from an internal station make a DNS
request to each of the following

**Default Value:** Not Configured

---

#### 6.5 — Ensure a secure anti-spyware profile is applied to all security policies permitting traffic to the Internet

| | |
|---|---|
| **Control ID** | 6.5 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Automated |

**Description:**
Create one or more anti-spyware profiles and collectively apply them to all security
policies permitting traffic to the Internet. The anti-spyware profiles may be applied to the
security policies directly or through a profile group.

**Rationale:**
By applying secure anti-spyware profiles to all applicable traffic, the threat of sensitive
data exfiltration or command-and-control traffic successfully passing through the firewall
is greatly reduced. Anti-spyware profiles are not restricted to particular protocols like
antivirus profiles, so anti-spyware profiles should be applied to all security policies
permitting traffic to the Internet. Assigning an anti-spyware profile to each trusted zone
will quickly and easily identify trusted hosts t

**Evidence Found:**
```
rules=['any-any-permit']
```

**Detail:**
Rules: any-any-permit.

**Remediation:**
Navigate to Objects > Security Profiles > Anti-Spyware.
Also navigate to Policies > Security.
Set one or more anti-spyware profiles to collectively apply to all inside to outside traffic
from any address to any address and any application and service.

**Audit Procedure:**
Navigate to Objects > Security Profiles > Anti-Spyware.
Also navigate to Policies > Security.
Verify there are one or more anti-spyware profiles that collectively apply to all inside to
outside traffic from any address to any address and any application and service.

**Default Value:** Not Configured

---

#### 6.7 — Ensure a secure Vulnerability Protection Profile is applied to all security rules allowing traffic

| | |
|---|---|
| **Control ID** | 6.7 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Automated |

**Description:**
For any security rule allowing traffic, apply a securely configured Vulnerability Protection
Profile. Careful analysis of the target environment should be performed before
implementing this configuration, as outlined by PAN’s “Threat Prevention Deployment
Tech Note” in the references section.

**Rationale:**
A Vulnerability Protection Profile helps to protect assets by alerting on, or blocking
network attacks. By applying a secure Vulnerability Protection Profile to all security rules
permitting traffic, all network traffic traversing the firewall will be inspected for attacks.
This protects both organizational assets from attack and organizational reputation from
damage.
Note that encrypted sessions do not allow for complete inspection.

**Evidence Found:**
```
rules=['any-any-permit']
```

**Detail:**
Rules: any-any-permit.

**Remediation:**
Navigate to Policies > Security.
For each Policy, under the Actions tab, select Vulnerability Protection.
Set it to use either the 'Strict' or the 'Default' profile, or a custom profile that complies
with the organization's policies, legal and regulatory requirements.

**Audit Procedure:**
Navigate to Policies > Security.
For each Policy, under the Actions tab, select Vulnerability Protection.
Verify either the 'Strict' or the 'Default' profile is selected, or a custom profile that
complies with the organization's policies, legal and regulatory requirements.

**Impact:**
Not configuring a Vulnerability Protection Profile means that network attacks will not be
logged, alerted on or blocked.

**Default Value:** Not Configured

---

#### 6.9 — Ensure that URL Filtering uses the action of “block” or “override” on the URL categories

| | |
|---|---|
| **Control ID** | 6.9 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Automated |

**Description:**
Ideally, deciding which URL categories to block, and which to allow, is a joint effort
between IT and another entity of authority within an organization—such as the legal
department or administration. For most organizations, blocking or requiring an override
on the following categories represents a minimum baseline: adult, hacking, command-
and-control, copyright-infringement, extremism, malware, phishing, proxy-avoidance-
and-anonymizers, and parked. Some organizations may add "unknown" and "dy

**Rationale:**
Certain URL categories pose a technology-centric threat, such as command-and-
control, copyright-infringement, extremism, malware, phishing, proxy-avoidance-and-
anonymizers, and parked. Users visiting websites in these categories, many times
unintentionally, are at greater risk of compromising the security of their system. Other
categories, such as adult, may pose a legal liability and will be blocked for those
reasons.

**Evidence Found:**
```
profile=default, missing=['proxy-avoidance-and-anonymizers']
```

**Detail:**
Missing: proxy-avoidance-and-anonymizers.

**Remediation:**
Navigate to Objects > Security Profiles > URL Filtering.
Set a URL filter so that all URL categories designated by the organization are listed.
Navigate to the Actions tab.
Set the action to Block.

**Audit Procedure:**
Navigate to Objects > Security Profiles > URL Filtering.
Verify that all URL categories designated by the organization are listed, and the action
is set to Block.

**Impact:**
Not having an effective URL Filtering configuration can leave an organization open to
legal action, internal HR issues, non-compliance with regulatory policies or productivity
loss.

**Default Value:** Not Configured

---

#### 6.10 — Ensure that access to every URL is logged

| | |
|---|---|
| **Control ID** | 6.10 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Automated |

**Description:**
URL filters should not specify any categories as Allow Categories.

**Rationale:**
Setting a URL filter to have one or more entries under Allow Categories will cause no
log entries to be produced in the URL Filtering logs for access to URLs in those
categories. For forensic, legal, and HR purposes, it is advisable to log access to every
URL. In many cases failure to log all URL access is a violation of corporate policy, legal
requirements or regulatory requirements.

**Evidence Found:**
```
allowed_count=1
```

**Detail:**
Use 'alert' instead of 'allow' to log all access. Count: 1.

**Remediation:**
Navigate to Objects > Security Profiles > URL Filtering.
For each permitted category, set the Site Access actioun to alert

**Audit Procedure:**
Navigate to Objects > Security Profiles > URL Filtering.
Verify that the for all allowed categories, that the Site Access action is set to alert

**Impact:**
Not having an effective URL Filtering configuration can leave an organization open to
legal action, internal HR issues, non-compliance with regulatory policies or productivity
loss.

**Default Value:** A default URL Filtering Security Profile is configured, with the following categories set to
"block": abused-drugs adult gambling hacking malware phishing questionable weapons
3 Categories are set to

---

#### 6.12 — Ensure secure URL filtering is enabled for all security policies allowing traffic to the Internet

| | |
|---|---|
| **Control ID** | 6.12 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Automated |

**Description:**
Apply a secure URL filtering profile to all security policies permitting traffic to the
Internet. The URL Filtering profile may be applied to the security policies directly or
through a profile group.

**Rationale:**
URL Filtering policies dramatically reduce the risk of users visiting malicious or
inappropriate websites. In addition, a complete URL history log for all devices is
invaluable when performing forensic analysis in the event of a security incident.
Applying complete and approved URL filtering to outbound traffic is a frequent
requirement in corporate policies, legal requirements or regulatory requirements.

**Evidence Found:**
```
rules=['any-any-permit']
```

**Detail:**
Rules: any-any-permit.

**Remediation:**
To Set URL Filtering: For each Security Profile that transits traffic to the internet,
navigate to Policies > Security > Security Profiles > [Policy Name] >
Actions.
Set a URL Filtering profile that complies with the policies of the organization is applied
to all Security Policies that transit traffic to the public internet.

**Audit Procedure:**
To Verify URL Filtering:
For each Security Policy that transits traffic to the public internet, navigate to Policies
> Security > Security Profiles > [Policy Name] > Actions.
Verify there is a URL Filtering profile that complies with the policies of the organization
is applied to all Security Policies that transit traffic to the public internet.

**Impact:**
Not having an effective URL Filtering configuration can leave an organization open to
legal action, internal HR issues, non-compliance with regulatory policies or productivity
loss.

**Default Value:** Not Configured

---

#### 6.15 — Ensure that a Zone Protection Profile with an enabled SYN Flood Action of SYN Cookies is attached to all untrusted zones

| | |
|---|---|
| **Control ID** | 6.15 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Automated |

**Description:**
Enable the SYN Flood Action of SYN Cookies for all untrusted zones. The Alert,
Activate, and Maximum settings for SYN Flood Protection depend highly on the
environment and device used. Perform traffic analysis on the specific environment and
firewall to determine accurate thresholds. Do not rely on default values to be
appropriate for an environment.
Setting these values for all interfaces is an approach that should be considered by many
organizations, as traffic floods can result from internal

**Rationale:**
Protecting resources and the firewall itself against DoS/DDoS attacks requires a layered
approach. Firewalls alone cannot mitigate all DoS attacks, however, many attacks can
be successfully mitigated. Utilizing SYN Cookies helps to mitigate SYN flood attacks,
where the CPU and/or memory buffers of the victim device become overwhelmed by
incomplete TCP sessions. SYN Cookies are preferred over Random Early Drop.

**Evidence Found:**
```
unprotected_zones=['dmz']
```

**Detail:**
CIS requires SYN Flood protection with SYN Cookies on all untrusted zones.

**Remediation:**
From GUI:
Navigate to Network > Network Profiles > Zone Protection > Zone
Protection Profile > Flood Protection tab.
Check the SYN box. Set the Action dropdown to SYN Cookies Set Alert to 20000 (or
appropriate for org). Set Activate to 25000 (50% of maximum for firewall model). Set
Maximum to 1000000 (or appropriate for org)
Navigate to Network > Zones. Open the zone facing any untrusted network, if one
does not exist create it. Set Zone Protection to the Zone Protection Profile
created.

**Audit Procedure:**
From GUI:
Navigate to Network > Network Profiles > Zone Protection > Zone
Protection Profile > Flood Protection tab.
Verify the SYN box is checked. Verify the Action dropdown is SYN Cookies. Verify Alert
is 20000 (or appropriate for org). Verify Activate is 25000 (50% of maximum for firewall
model). Verify Maximum is 1000000 (or appropriate for org).
Navigate to Network > Zones. Open the zone facing any untrusted network. Verify that
Zone Protection has the Zone Protection Profile set to the Profile created.

**Impact:**
Not configuring a Network Zone Protection Profile on untrusted interfaces leaves an
organization exposed to common attacks and reconnaissance from those untrusted
networks. Not configuring a Zone Protection Profile for internal networks leaves an
organization vulnerable to malware, software or hardw

**Default Value:** Not Configured

---

#### 6.19 — Ensure that User Credential Submission uses the action of “block” or “continue” on the URL categories

| | |
|---|---|
| **Control ID** | 6.19 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Automated |

**Description:**
Ideally user names and passwords user within an organization are not used with third
party sites. Some sanctioned SAS applications may have connections to the corporate
domain, in which case they will need to be exempt from the user credential submission
policy through a custom URL category.

**Rationale:**
Preventing users from having the ability to submit their corporate credentials to the
Internet could stop credential phishing attacks and the potential that a breach at a site
where a user reused credentials could lead to a credential stuffing attack.

**Evidence Found:**
```
mode=
```

**Detail:**
CIS requires User Credential Submission to use 'block' or 'continue'.

**Remediation:**
Navigate to Objects > Security Profiles > URL Filtering.
Choose the Categories tab. Set the User Credential Submitting action on all
enabled URL categories is either block or continue, as appropriate to your
organization and the category.
Under the User Credential Detection tab set the User Credential Detection
value to a setting appropriate to your organization, any value except Disabled. Set the
Log Severity to a value appropriate to your organization and your logging or SIEM
solution.

**Audit Procedure:**
Navigate to Objects > Security Profiles > URL Filtering.
Choose the Categories tab. Verify that the User Credential Submitting action on
all enabled URL categories is set to either block or continue.
Under the User Credential Detection tab ensure the User Credential
Detection is set to a value appropriate to your organization, and is not set to
Disabled. Verify that the Log Severity value is set to a value appropriate to your
organization and your logging or SIEM solution.

**Impact:**
Not preventing users from submitting their corporate credentials to the Internet can
leave them open to phishing attacks or allow for credential reuse on unauthorized sites.
Using internal email accounts provides malicious actors with intelligence information,
which can be used for phishing, credent

**Default Value:** Not Configured

---

#### 6.20 — Ensure that 'Wildfire Inline ML Action' on antivirus profiles are set to reset-both on all decoders except 'imap' and 'pop3'

| | |
|---|---|
| **Control ID** | 6.20 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Manual |

**Description:**
Configure 'Wildfire Inline ML Action' on antivirus profiles to a value of 'reset-both' for all
decoders except imap and pop3 under 'Wildfire Inline ML Action'. If required by the
organization's email implementation, configure imap and pop3 decoders to 'alert' under
'Wildfire Inline ML Action'.

**Rationale:**
Starting from PanOS 10, Wildfire supports real-time detection and blocking. As more
attacks are designed to bypass signature-based protection, real-time signatureless-
based protection is needed. Antivirus signatures produce low false positives. By
blocking any detected malware through the specified decoders, the threat of malware
propagation through the firewall is greatly reduced. It is recommended to mitigate
malware found in pop3 and imap through a dedicated antivirus gateway. Due to the
nat

**Evidence Found:**
```
profiles=['default-av', 'weak-av']
```

**Detail:**
Profiles: default-av, weak-av. Configure Inline ML Actions on AV profiles.

**Remediation:**
Navigate to Objects > Security Profiles > Antivirus
Set antivirus profiles to have all decoders set to reset-both for Wildfire Inline ML
Action. If imap and pop3 are required in the organization, set the imap and pop3
decoders are set to alert for Wildfire Inline ML Action.

**Audit Procedure:**
Navigate to Objects > Security Profiles > Antivirus
Verify that antivirus profiles have all decoders set to reset-both for Wildfire Inline
ML Action. If imap and pop3 are required in the organization, verify that the imap and
pop3 decoders are set to alert for Wildfire Inline ML Action.

**Default Value:** Not Configured

---

#### 6.21 — Ensure that 'Wildfire Inline ML' on antivirus profiles are set to enable for all file types

| | |
|---|---|
| **Control ID** | 6.21 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Automated |

**Description:**
Configure 'Wildfire Inline ML' on antivirus profiles to a value of 'enable' for all file types.

**Rationale:**
Starting from PanOS 10, Wildfire supports real-time detection and blocking. As more
attacks are designed to bypass signature-based protection, real-time signatureless-
based protection is needed. With this new functionality, common file types used for
malware delivery such as Windows Executables, PowerShell Script, MSOffice, Shell,
and Executable Linked Format (ELF) can be inspected using Wildfire and malicious files
are blocked in real-time.
Audit:
Navigate to Objects > Security Profiles > Anti

**Evidence Found:**
```
profiles=['default-av', 'weak-av']
```

**Detail:**
Profiles: default-av, weak-av.

**Remediation:**
Navigate to Objects > Security Profiles > Antivirus
Go to Wildfire Inline ML tab. Set enable (inherit per-protocol actions) for
all Model on Action Setting.

**Audit Procedure:**
Navigate to Objects > Security Profiles > Antivirus
Go to Wildfire Inline ML tab. Verify that all Action Setting are set to enable
(inherit per-protocol actions).

**Default Value:** Not Configured

---

#### 6.22 — Ensure that 'Inline Cloud Analysis' on Vulnerability Protection profiles are enabled if 'Advanced Threat Prevention' is available

| | |
|---|---|
| **Control ID** | 6.22 |
| **Status** | FAIL |
| **Severity** | Info |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Automated |

**Description:**
Enable 'Inline Cloud Analysis' on Vulnerability Protection profiles to combat zero-day
threats.

**Rationale:**
Starting from PanOS 11, Palo Alto Networks now operates new inline deep learning
detection engines in the Advanced Threat Prevention cloud to analyze traffic for
command injection and SQL injection vulnerabilities in real-time to protect users against
zero-day threats. By operating cloud-based detection engines, you can access a wide
array of detection mechanisms that are updated and deployed automatically without
requiring the user to download update packages or operate process intensive, firew

**Detail:**
CIS requires Inline Cloud Analysis on VP profiles. This requires Advanced Threat Prevention license. Verify in Device > Licenses.

**Remediation:**
Navigate to Objects > Security Profiles > Vulnerability Protection
Go to Inline Cloud Analysis tab. Tick the checkbox for Enable cloud inline
analysis. Verify that all Model action is set as alert.
Note that, firewall device certificate is used to authenticate to the Advanced Threat
Prevention inline cloud analysis service. This step is required before 'Inline Cloud
Analysis' can be used. Refer to reference for detailed guide.

**Audit Procedure:**
Navigate to Objects > Security Profiles > Vulnerability Protection
Go to Inline Cloud Analysis tab. Verify that it is enabled and all Model action is set
as alert.

**Default Value:** Not Configured

---

#### 6.23 — Ensure that 'Cloud Inline Categorization' on URL Filtering profiles are enabled if 'Advanced Threat Prevention' is available

| | |
|---|---|
| **Control ID** | 6.23 |
| **Status** | FAIL |
| **Severity** | Info |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Automated |

**Description:**
Enable both 'Local Inline Categorization' and 'Cloud Inline Categorization' on URL
Filtering profiles to evaluate suspicious web page contents in real-time to protect users
against zero-day threats.

**Rationale:**
Starting from PanOS 10, Palo Alto Networks Advanced URL Filtering now operates a
series of inline cloud-based deep learning detectors that evaluate suspicious web page
contents in real-time to protect users against zero-day threats. This includes cloaked
websites, multi-step attacks, CAPTCHA challenges, and previously unseen one-time-
use URLs.
Audit:
Navigate to Objects > Security Profiles > URL Filtering
Go to Inline Categorization tab. Verify that it is enabled for both Enable local
inline ca

**Detail:**
CIS requires Cloud Inline Categorization on URL Filtering profiles. Requires Advanced Threat Prevention license.

**Remediation:**
Navigate to Objects > Security Profiles > URL Filtering
Go to Inline Categorization tab. Tick the checkbox for both Enable local inline
categorization and Enable cloud inline categorization.
Note that:
1. Firewall device certificate is used to authenticate to the Advanced Threat
Prevention inline cloud analysis service. This step is required before 'Inline Cloud
Analysis' can be used. Refer to reference for detailed guide.
2. 'Local Inline Categorization' can be enabled with just the URL Filtering license
(no Advanced Threat Prevention is needed).

**Audit Procedure:**
Navigate to Objects > Security Profiles > URL Filtering
Go to Inline Categorization tab. Verify that it is enabled for both Enable local
inline categorization and Enable cloud inline categorization.

**Default Value:** Not Configured

---

#### 6.24 — Ensure that 'Inline Cloud Analysis' on Anti-Spyware profiles are enabled if 'Advanced Threat Prevention' is available

| | |
|---|---|
| **Control ID** | 6.24 |
| **Status** | FAIL |
| **Severity** | Info |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Manual |

**Description:**
Enable 'Inline Cloud Analysis' on Anti-Spyware profiles to detect and protection against
advanced, highly-evasive zero-day command-and-control (C2) threats.

**Rationale:**
Starting from PanOS 10, Palo Alto Networks now operates a series of ML-based
detection engines in the Advanced Threat Prevention cloud to analyze traffic for
advanced C2 (command-and-control) and spyware threats in real-time to protect users
against zero-day threats. By operating cloud-based detection engines, you can access
a wide array of detection mechanisms that are updated and deployed automatically
without requiring the user to download update packages or operate process intensive,
firewal

**Detail:**
CIS requires Inline Cloud Analysis on Anti-Spyware profiles. Requires Advanced Threat Prevention license.

**Remediation:**
Navigate to Objects > Security Profiles > Anti-Spyware
Go to Inline Cloud Analysis tab. Tick the checkbox for Enable cloud inline
analysis. Verify that all Model action is set as reset-both.
Note that, firewall device certificate is used to authenticate to the Advanced Threat
Prevention inline cloud analysis service. This step is required before Inline Cloud
Analysis can be used. Refer to reference for detailed guide.

**Audit Procedure:**
Navigate to Objects > Security Profiles > Anti-Spyware
Go to Inline Cloud Analysis tab. Verify that it is enabled and all Model action is set
as reset-both.

**Default Value:** Not Configured

---

#### 6.25 — Ensure that 'DNS Policies' is configured on Anti-Spyware profiles if 'DNS Security' license is available

| | |
|---|---|
| **Control ID** | 6.25 |
| **Status** | FAIL |
| **Severity** | Info |
| **Level** | Level 1 |
| **Section** | Security Profiles |
| **Assessment** | Manual |

**Description:**
DNS security is an extensible cloud-based service capable of generating DNS
signatures using advanced predictive analytics and machine learning. DNS Security
protects from sophisticated DNS-based attacks.

**Rationale:**
DNS traffic are normally allowed on firewall. With this in mind, attackers leverage on this
attack surface to evade detections or extract out data. Starting from PanOS 9, Palo Alto
Networks has launched DNS Security services to combat against evassive malwares
and to detect DNS tunneling activities.
For DNS Security to be effective, "Threat Prevention" or "Advanced Threat Prevention"
license must be purchased in addition of "DNS Security" license.
Audit:
Navigate to Objects > Security Profiles >

**Detail:**
CIS requires DNS Security policies on Anti-Spyware profiles. Requires DNS Security license.

**Remediation:**
Navigate to Objects > Security Profiles > Anti-Spyware
Go to DNS Policies tab. Configure policy action to sinkhole for all DNS Security
categories.
On Command and control Domains category, set the packet capture option to
extended-capture.

**Audit Procedure:**
Navigate to Objects > Security Profiles > Anti-Spyware
Go to DNS Policies tab. Verify that policy action is set to sinkhole for all DNS
Security categories.
On Command and control Domains category, verify that the packet capture option to
extended-capture.Navigate to Objects > Security Profiles > Anti-Spyware
Go to DNS Policies tab. Configure policy action to sinkhole for all DNS Security
categories.
On Command and control Domains category, set the packet capture option to
extended-capture

**Default Value:** Not Configured

---

### Security Policies

#### 7.1 — Ensure application security policies exist when allowing traffic from an untrusted zone to a more trusted zone

| | |
|---|---|
| **Control ID** | 7.1 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 2 |
| **Section** | Security Policies |
| **Assessment** | Automated |

**Description:**
When permitting traffic from an untrusted zone, such as the Internet or guest network, to
a more trusted zone, such as a DMZ segment, create security policies specifying which
specific applications are allowed.
**Enhanced Security Recommendation: ** Require specific application policies when
allowing any traffic, regardless of the trust level of a zone. Do not rely solely on port
permissions. This may require SSL interception, and may also not be possible in all
environments.

**Rationale:**
To avoid unintentionally exposing systems and services, rules allowing traffic from
untrusted zones to trusted zones should be as specific as possible. Application-based
rules, as opposed to service/port rules, further tighten what traffic is allowed to pass.
Similarly, traffic from trusted to untrusted networks should have a security policy set,
with application-based rules. A "catch-all" rule that allows all applications will also allow
malware traffic. The goal should be to understand both in

**Evidence Found:**
```
rules_with_app_any=['any-any-permit']
```

**Detail:**
CIS requires specific applications in security policies rather than 'any'. Rules with application=any: any-any-permit.

**Remediation:**
Navigate to Policies > Security.
For all Security Policies that transit from a less trusted to a more trusted interface,
set the Application and Service values to match the exposed application. For
instance, for a web server exposed to the internet from a DMZ: Source tab: Zone set to
OUTSIDE / Address set to Any Destination tab: Zone set to DMZ / Address set to [DMZ
Host Object] Application tab: set to web-browsing Service/URL Category tab:
set Service to ether:
• application-default or:
• service-http and/or service-https
**Enhanced Security Recommendation: **
Set these values for Policies on all Interfaces, for traffic in all directions. For each
Security Policy, set the Application and Service values to match the exposed
application.

**Audit Procedure:**
Navigate to Policies > Security.
For all Security Policies that transit from a less trusted to a more trusted interface, that
the appropriate Application and Service values are set. For instance, for a web
server exposed to the internet from a DMZ: Source tab: Zone set to OUTSIDE / Address
set to Any Destination tab: Zone set to DMZ / Address set to [DMZ Host Object]
Application tab: set to web-browsing Service/URL Category tab: set Service to
ether:
• application-default or:
• service-http and/or service-https
**Enhanced Security Recommendation: **
Assess this setting for Policies on all Interfaces, for traffic in all directions. Ensure that
for each Security Policy that the appropriate settings are set for both Application and
Service

**Impact:**
Setting application based rules on both inbound and outbound traffic ensures that the
traffic on the protocol and port being specified is actually the application that you expect.
For outbound traffic, the days of "we trust our users" is well past us, that statement also
implies that we trust the ma

**Default Value:** Not Configured

---

#### 7.2 — Ensure 'Service setting of ANY' in a security policy allowing traffic does not exist

| | |
|---|---|
| **Control ID** | 7.2 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Security Policies |
| **Assessment** | Automated |

**Description:**
Create security policies specifying application-default for the Service setting, in addition
to the specific ports desired. The Service setting of any should not be used for any
policies that allow traffic.

**Rationale:**
App-ID requires a number of packets to traverse the firewall before an application can
be identified and either allowed or dropped. Due to this behavior, even when an
application is defined in a security policy, a service setting of any may allow a device in
one zone to perform ports scans on IP addresses in a different zone. In addition, this
recommendation helps to avoid an App-ID cache pollution attack.
Because of how App-ID works, configuring the service setting to "Any" allows some
initial

**Evidence Found:**
```
rules_with_service_any=['any-any-permit']
```

**Detail:**
Service set to 'any' allows port scanning and App-ID cache pollution. Use 'application-default' instead. Rules: any-any-permit.

**Remediation:**
Navigate to Policies > Security.
For each exposed host, set a Security Policy exists with:
• Source tab: Zone set to OUTSIDE Address set to any
• Destination tab: Zone set to DMZ / Address set to <DMZ Host Object>
• Application tab: Application set to web-browsing (or appropriate
application)
• Service tab: Service set to application-default. The value of any should
never be used

**Audit Procedure:**
Navigate to Policies > Security.
For each exposed host, verify that a Security Policy exists with:
• Source tab: Zone set to OUTSIDE Address set to any
• Destination tab: Zone set to DMZ / Address set to <DMZ Host Object>
• Application tab: Application set to web-browsing (or appropriate
application)
• Service tab: Service set to application-default. The value of any should
never be used

**Default Value:** Not Configured

---

#### 7.3 — Ensure 'Security Policy' denying any/all traffic to/from IP addresses on Trusted Threat Intelligence Sources Exists

| | |
|---|---|
| **Control ID** | 7.3 |
| **Status** | FAIL |
| **Severity** | High |
| **Level** | Level 1 |
| **Section** | Security Policies |
| **Assessment** | Automated |

**Description:**
Create a pair of security rules at the top of the security policies ruleset to block traffic to
and from IP addresses known to be malicious.
Note: This recommendation (as written) requires a Palo Alto Networks "Threat
Prevention License". Third Party and Open Source Threat Intelligence Feeds can also
be used for this purpose.

**Rationale:**
Creating rules that block traffic to/from known malicious sites from Trusted Threat
Intelligence Sources protects you against IP addresses that Palo Alto Networks has
proven to be used almost exclusively to distribute malware, initiate command-and-
control activity, and launch attacks.

**Detail:**
CIS requires deny rules for traffic to/from known malicious IP addresses (Palo Alto Networks EDLs: Known Malicious, High Risk, Tor Exit, Bulletproof IPs).

**Remediation:**
Navigate to Policies > Security
Create a Security Policy similar to:
• General tab: Name set to Deny to Malicious IP
• Source tab: Source Zone set to Any,
• Destination tab: Destination Zone set to Any, Destination Address set to
Palo Alto Networks - Known malicious IP addresses,Palo Alto
Networks - High risk IP addresses, Palo Alto Networks - Tor exit
IP addresses, Palo Alto Networks - Bulletproof IP addresses
• Application tab: Application set to Any
• Service/URL Category tab: Service set to Any
• Actions tab: Action set to Block, Profile Type set to None
Create a Security Policy similar to:
• General tab: Name set to Deny from Malicious IP
• Source tab: Source Zone set to Any, Source Address set to Palo Alto
Networks - Known malicious IP addresses,Palo Alto Networks - High
risk IP addresses, Palo Alto Networks - Tor exit IP addresses, Palo
Alto Networks - Bulletproof IP addresses
• Destination tab: Destination Zone set to Any
• Application tab: Application set to Any
• Service/URL

**Audit Procedure:**
Navigate to Policies > Security
Verify a Security Policy exists similar to:
• General tab: Name set to Deny to Malicious IP
• Source tab: Source Zone set to Any,
• Destination tab: Destination Zone set to Any, Destination Address set to
Palo Alto Networks - Known malicious IP addresses,Palo Alto
Networks - High risk IP addresses, Palo Alto Networks - Tor exit
IP addresses, Palo Alto Networks - Bulletproof IP addresses
• Application tab: Application set to Any
• Service/URL Category tab: Service set to Any
• Actions tab: Action set to Block, Profile Type set to None
Verify a Security Policy exists similar to:
• General tab: Name set to Deny from Malicious IP
• Source tab: Source Zone set to Any, Source Address set to Palo Alto
Networks - Known malicious IP addresses,Palo Alto Networks - High
risk IP addresses, Palo Alto Networks - Tor exit IP addresses, Palo
Alto Networks - Bulletproof IP addresses
• Destination tab: Destination Zone set to Any
• Application tab: Application set to Any

**Impact:**
While not foolproof, simply blocking traffic from known malicious hosts allows more
resources to be devoted to analyzing traffic from other sources for malicious content.
This approach is a recommended part of most "Defense in Depth" recommendations,
allowing defenders to focus more deeply on traffi

**Default Value:** Not Configured

---

#### 7.4 — Ensure that logging is enabled on built-in default security policies

| | |
|---|---|
| **Control ID** | 7.4 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 1 |
| **Section** | Security Policies |
| **Assessment** | Manual |

**Description:**
Enable logging on built-in default security policies "intrazone-default" and "interzone-
default"

**Rationale:**
By default, these default security policies does not have logging enabled. This enables
SOC or security analyst to do further investigations on security incidents especially on
threat hunting or incident response activities.
Audit:
Navigate to Policies > Security
Go to default policies intrazone-default and interzone-default. On Actions tab,
verify that log setting has Log at Session End is enabled.
Remediation:
Navigate to Policies > Security
Go to default policies intrazone-default and interzo

**Detail:**
CIS requires Log at Session End on intrazone-default and interzone-default policies. These policies were not found in the config — they may use PAN-OS defaults (logging disabled).

**Remediation:**
Navigate to Policies > Security
Go to default policies intrazone-default and interzone-default. On Actions tab,
enable Log at Session End on log setting.

**Audit Procedure:**
Navigate to Policies > Security
Go to default policies intrazone-default and interzone-default. On Actions tab,
verify that log setting has Log at Session End is enabled.

**Default Value:** Disabled

---

### Decryption

#### 8.2 — Ensure 'SSL Inbound Inspection' is required for all untrusted traffic destined for servers using SSL or TLS

| | |
|---|---|
| **Control ID** | 8.2 |
| **Status** | FAIL |
| **Severity** | Medium |
| **Level** | Level 1 |
| **Section** | Decryption |
| **Assessment** | Manual |

**Description:**
Configure SSL Inbound Inspection for all untrusted traffic destined for servers using
SSL or TLS.

**Rationale:**
Without SSL Inbound Inspection, the firewall is not able to protect SSL or TLS-enabled
webservers against many threats.

**Detail:**
Without SSL Inbound Inspection, the firewall cannot protect SSL/TLS-enabled servers from many threat types.

**Remediation:**
Navigate to Policies > Decryption.
Set SSL Inbound Inspection appropriately for all untrusted traffic destined for servers
using SSL or TLS.
Navigate to Policies > Decryption. For each service published to the internet (or
other untrusted zones), create a Policy and set the following options:
• General tab: Name set to a descriptive name
• Source: Source Zone set to the target zone (Internet in many cases). Source
Address set to the target address space (Any for internet traffic)
• Destination tab: Destination Zone should be set to the appropriate zone, or
Any. Destination Address set to the target host address
• Options tab: Type set to SSL Inbound Inspection
Note:
1. Private key of the either the Root CA cert or Intermediate Root CA should be
imported into the firewall in order for it to perform SSL decryption.
2. This private key is the same one used by the internal application (behind the
firewall).

**Audit Procedure:**
Navigate to Policies > Decryption.
Verify SSL Inbound Inspection is set appropriately for all untrusted traffic destined for
servers using SSL or TLS.
Navigate to Policies > Decryption. For each service published to the internet (or
other untrusted zones), verify the following settings:
• General tab: Name set to a descriptive name
• Source: Source Zone set to the target zone (Internet in many cases). Source
Address set to the target address space (Any for internet traffic)
• Destination tab: Destination Zone should be set to the appropriate zone, or
Any. Destination Address set to the target host address
• Options tab: Type set to SSL Inbound Inspection

**Impact:**
Not decrypting inbound traffic to TLS encrypted services means that inspection for
many common attacks cannot occur on the firewall. This means that all defenses
against these attacks are up to the host.

**Default Value:** Not Configured

---

#### 8.3 — Ensure that the Certificate used for Decryption is Trusted

| | |
|---|---|
| **Control ID** | 8.3 |
| **Status** | FAIL |
| **Severity** | Info |
| **Level** | Level 2 |
| **Section** | Decryption |
| **Assessment** | Manual |

**Description:**
The CA Certificate used for in-line HTTP Man in the Middle should be trusted by target
users. For SSL Forward Proxy configurations, there are classes of users that need to
be considered.
1: Users that are members of the organization, users of machines under control of the
organization. For these people and machines, ensure that the CA Certificate is in one of
the Trusted CA certificate stores. This is easily done in Active Directory, using Group
Policies for instance. A MDM (Mobile Device Manage

**Rationale:**
Using a self-signed certificate, or any certificate that generates a warning in the
browser, means that members of the organization have no method of determining if
they are being presented with a legitimate certificate, or an attacker's "man in the
middle' certificate. It also very rapidly teaches members of the organization to bypass all
security warnings of this type.
Audit:
Verify the CA Certificate(s):
Navigate to Device > Certificate Management > Certificates
• Verify that appropriate inte

**Detail:**
CIS L2 requires the CA certificate used for SSL Forward Proxy to be trusted by target clients. Verify the certificate is from a trusted CA and is deployed to all client trust stores.

**Remediation:**
Set the CA Certificate(s):
Navigate to Device > Certificate Management > Certificates. Import the
appropriate CA Certificates from any internal Certificate Authorities.
Alternatively, generate a self-signed certificate for an internal CA on the firewall, and
then import the root certificate for that CA into the trusted CA list of target clients. In an
Active Directory environment this can be facilitated using a Group Policy.
Set the Certificate Profile needed for the SSL Forward Proxy:
• Navigate to Device > Certificate Management > Certificate Profile.
Set the decryption profile to include the settings described in the SSL Forward Proxy
guidance in this document

**Audit Procedure:**
Verify the CA Certificate(s):
Navigate to Device > Certificate Management > Certificates
• Verify that appropriate internal certificates are imported, and that all certificates in
the list are valid. In particular, verify the Subject, Issuer, CA, Expires,
Algorithm and Usage fields
• Alternatively, if an internal CA is implemented on the firewall, verify that target
clients have the root certificate for this CA imported into their list of trusted
certificate authorities.
Verify the Certificate Profile needed for the SSL Forward Proxy:
• Navigate to Device > Certificate Management > Certificate Profile.
Verify that an appropriate profile is created.

**Default Value:** Decryption is not enabled by default.

---
