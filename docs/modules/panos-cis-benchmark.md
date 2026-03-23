# Module: PAN-OS CIS Benchmark (`panos.cis_benchmark`)

Assesses a Palo Alto Networks firewall configuration against the
**CIS Palo Alto Firewall 11 Benchmark v1.2.0** (October 2025).

Works entirely from a configuration export (XML file). No live connection to
the firewall is required.

> **Benchmark source:** CIS Palo Alto Firewall 11 Benchmark v1.2.0, 79 controls
> across 8 sections. The benchmark YAML definition lives at
> `benchmarks/cis/cis_palo_alto_fw11_v1.2.0.yaml`.

---

## How It Works

```
running-config.xml
      |
      v
 PANOSConfig          <- parser reads and structures the XML
      |
      v
 CIS check functions  <- each function tests one control, returns Finding or None
      |
      v
 list[Finding]        <- structured results with severity, evidence, remediation
```

The parser and the checks are intentionally separate. If you want to inspect
config data without running checks -- for scripting, debugging, or building your
own rules -- use the parser directly.

---

## Prerequisites

- Python >= 3.11
- A PAN-OS running configuration export (`running-config.xml`)
- OpenWatcher installed: `pip install -e ".[dev]"` from the repo root — this
  also installs the `openwatcher` executable on your PATH

See [docs/guides/exporting-panos-config.md](../guides/exporting-panos-config.md)
for step-by-step instructions on getting the config file from your firewall.

---

## Quickstart

### Run the CIS benchmark

```bash
# Install (once, from repo root)
pip install -e ".[dev]"

# Run the assessment — auto-generates running-config_panos_cis_benchmark_report.md in cwd
openwatcher run \
  --module panos.cis_benchmark \
  --target /path/to/running-config.xml

# Write the report to a specific file
openwatcher run \
  --module panos.cis_benchmark \
  --target /path/to/running-config.xml \
  --output ~/Downloads/panos_report.md

# Print to stdout instead of writing a file
openwatcher run \
  --module panos.cis_benchmark \
  --target /path/to/running-config.xml \
  --output none

# Choose a report format
openwatcher run \
  --module panos.cis_benchmark \
  --target /path/to/running-config.xml \
  --format executive \
  --output exec-report.md
```

#### `--output` behaviour

| Value | Result |
|-------|--------|
| omitted (default) | Auto-generates `<target-stem>_<module>_report.md` in the current directory |
| `<path>` | Writes report to that file |
| `none` | Prints report to stdout |

#### `--format` options

| Value | Audience | Contents |
|-------|----------|----------|
| `full` (default) | Both | Executive summary + per-control admin detail |
| `executive` | Auditors / management | Compliance summary, section pass rates, severity table |
| `admin` | Firewall admins | Failing controls only, with evidence and step-by-step remediation |

#### List available modules

```bash
openwatcher modules
```

### Use the parser directly (available now)

```python
from openwatcher.modules.panos.parser import PANOSConfig

config = PANOSConfig.from_file("/path/to/running-config.xml")

# Basic metadata
print(config.hostname)         # fw01-prod
print(config.pan_os_version)   # 11.0.2

# Management plane
svc = config.management_services()
print(svc.http_disabled)       # True
print(svc.telnet_disabled)     # True
print(config.login_banner)     # "UNAUTHORIZED ACCESS IS PROHIBITED..."
print(config.idle_timeout)     # 10  (minutes)

lockout = config.admin_lockout()
print(lockout.failed_attempts) # 5
print(lockout.lockout_time)    # 30  (minutes)

# Authentication
pc = config.password_complexity()
print(pc.enabled)              # True
print(pc.minimum_length)       # 12

for admin in config.administrators():
    print(admin.name, admin.role, admin.auth_profile)

# Infrastructure
ntp = config.ntp_servers()
print(ntp.primary, ntp.secondary)

# Security policy
for rule in config.security_rules():
    if rule.is_any_any:
        print(f"[HIGH] any/any/allow rule: {rule.name!r}")
    if not rule.profile_setting.has_any_profile and not rule.disabled:
        print(f"[MEDIUM] rule has no security profile: {rule.name!r}")

# Security profiles
for profile in config.antispyware_profiles():
    if not profile.sinkholing_enabled:
        print(f"[MEDIUM] DNS sinkholing not configured in: {profile.name!r}")

for profile in config.wildfire_profiles():
    for rule in profile.rules:
        if rule["analysis"] not in ("public-cloud", "private-cloud"):
            print(f"[HIGH] WildFire analysis not set in profile: {profile.name!r}")
```

---

## Standalone Audit Example

[`examples/panos_cis_audit.py`](../../examples/panos_cis_audit.py) is a
self-contained script that demonstrates using the parser APIs directly to build
a custom check set and write a Markdown report. It is useful when you want to
run a specific subset of controls, add your own logic, or build on the parser
without going through the module interface.

For running the full benchmark, prefer `openwatcher run` (see [Quickstart](#quickstart) above).
The example script covers a representative cross-section of 36 checks:

| CIS ID | Title | Section | Severity | Check Type |
|--------|-------|---------|----------|------------|
| 1.1.1.1 | Syslog logging configured | Device Setup | HIGH | Scalar |
| 1.1.2 | Login banner configured | Device Setup | LOW | Scalar |
| 1.2.3 (HTTP) | HTTP management interface disabled | Device Setup | HIGH | Scalar |
| 1.2.3 (Telnet) | Telnet management interface disabled | Device Setup | HIGH | Scalar |
| 1.3.1 | Password complexity enabled | Device Setup | HIGH | Scalar |
| 1.3.2 | Minimum password length >= 12 | Device Setup | HIGH | Scalar |
| 1.3.3 | Minimum uppercase letters >= 1 | Device Setup | MEDIUM | Scalar |
| 1.3.4 | Minimum lowercase letters >= 1 | Device Setup | MEDIUM | Scalar |
| 1.3.5 | Minimum numeric characters >= 1 | Device Setup | MEDIUM | Scalar |
| 1.3.6 | Minimum special characters >= 1 | Device Setup | MEDIUM | Scalar |
| 1.3.9 | Password history >= 24 | Device Setup | MEDIUM | Scalar |
| 1.4.1 | Admin idle timeout <= 10 min | Device Setup | MEDIUM | Scalar |
| 1.4.2 | Admin lockout: 1–5 failed attempts | Device Setup | HIGH | Scalar |
| 1.4.2 | Admin lockout duration >= 30 min | Device Setup | HIGH | Scalar |
| 1.6.2 | Primary NTP server configured | Device Setup | MEDIUM | Scalar |
| 1.6.2 | Secondary NTP server configured | Device Setup | LOW | Scalar |
| 2.2 | WMI probing disabled | User Identification | HIGH | Scalar |
| 2.3 | Admin account inventory | User Identification | INFO | Per-admin |
| 3.1 | HA configured with session sync | High Availability | MEDIUM | Scalar |
| 3.2 | HA link or path monitoring enabled | High Availability | MEDIUM | Scalar |
| 3.3 | HA passive link state / preemptive | High Availability | MEDIUM | Scalar |
| 4.1 | AV update: hourly, download-and-install | Dynamic Updates | HIGH/MEDIUM | Scalar ×2 |
| 4.2 | App+Threats update: daily or shorter | Dynamic Updates | HIGH | Scalar |
| 5.2 | WildFire analysis target per profile | WildFire | HIGH | Per-profile rule |
| 5.3 | WildFire decrypted content forwarding | WildFire | HIGH | Scalar |
| 5.6 | WildFire update schedule: real-time | WildFire | HIGH | Scalar |
| 6.1 | AV decoder actions (reset-both) | Security Profiles | HIGH | Per-AV-profile |
| 6.4 | DNS sinkholing on anti-spyware profiles | Security Profiles | HIGH | Per-profile |
| 6.9 | URL Filtering blocks required categories | Security Profiles | HIGH | Per-profile |
| 6.15 | Zone Protection Profile assigned to zone | Security Profiles | HIGH | Per-zone |
| 7.1 | No allow rules with application=any | Security Policies | HIGH | Per-rule |
| 7.2 | No allow rules with service=any | Security Policies | HIGH | Per-rule |
| 7.x | No any/any/allow rules | Security Policies | HIGH | Per-rule |
| 7.x | All allow rules have a security profile | Security Policies | MEDIUM | Per-rule |
| 8.1 | SSL Forward Proxy policy configured | Decryption | HIGH | Scalar |
| 8.2 | SSL Inbound Inspection policy configured | Decryption | MEDIUM | Scalar |

**Usage:**

```bash
# Install the package first (from repo root)
pip install -e ".[dev]"

# Run the example script directly (customization-friendly alternative to the CLI)
python examples/panos_cis_audit.py /path/to/running-config.xml
```

The script accepts the config path as a positional argument. If omitted, it
falls back to `../merged-running-config.xml` relative to the current working
directory.

**Output format:** The Markdown report contains an executive summary table
(total checks, pass/fail counts by severity) followed by per-family sections
with a finding table and remediation steps for every failing control.

---

## Parser Reference

All methods are on `PANOSConfig`. Instantiate with `PANOSConfig.from_file(path)`.

### Metadata

| Method / Property | Returns | Description |
|---|---|---|
| `hostname` | `str` | Device hostname from config |
| `pan_os_version` | `str` | PAN-OS version (from XML root attribute) |
| `domain` | `str` | Domain name |

### Management Plane

| Method / Property | Returns | Description |
|---|---|---|
| `management_services()` | `ManagementServices` | Which protocols are enabled/disabled on the mgmt interface |
| `login_banner` | `str` | Configured login warning banner |
| `idle_timeout` | `Optional[int]` | Session idle timeout in minutes (`None` = not set) |
| `admin_lockout()` | `AdminLockout` | Failed login threshold and lockout duration |
| `ntp_servers()` | `NTPServers` | Primary and secondary NTP server addresses |
| `dns_servers()` | `DNSServers` | Primary and secondary DNS server addresses |
| `syslog_servers()` | `list[SyslogServer]` | All configured syslog destinations |

`ManagementServices` fields -- all `Optional[bool]`, `None` means not explicitly configured:

| Field | What `True` means |
|---|---|
| `http_disabled` | HTTP management is off |
| `https_disabled` | HTTPS management is off |
| `telnet_disabled` | Telnet is off |
| `ssh_disabled` | SSH is off |
| `snmp_disabled` | SNMP is off |
| `icmp_disabled` | ICMP to mgmt interface is off |

### Authentication

| Method | Returns | Description |
|---|---|---|
| `password_complexity()` | `PasswordComplexity` | All complexity policy fields |
| `administrators()` | `list[Administrator]` | Every admin account with role and auth profile |

`PasswordComplexity` fields (all `Optional` -- `None` means not configured):

| Field | Type | CIS relevance |
|---|---|---|
| `enabled` | `bool` | Complexity enforcement is on |
| `minimum_length` | `int` | CIS requires >= 12 |
| `minimum_uppercase` | `int` | At least 1 uppercase |
| `minimum_lowercase` | `int` | At least 1 lowercase |
| `minimum_numeric` | `int` | At least 1 digit |
| `minimum_special` | `int` | At least 1 special character |
| `block_repeated_characters` | `int` | Blocks runs of the same character |
| `password_history_count` | `int` | Prevents password reuse |
| `block_username_inclusion` | `bool` | Password cannot contain username |

### Security Policy

| Method | Returns | Description |
|---|---|---|
| `security_rules(vsys="vsys1")` | `list[SecurityRule]` | All security policy rules for the vsys |

`SecurityRule` fields:

| Field | Type | Description |
|---|---|---|
| `name` | `str` | Rule name |
| `disabled` | `bool` | Rule is inactive |
| `action` | `str` | `allow`, `deny`, `drop`, `reset-client`, `reset-server`, `reset-both` |
| `from_zones` | `list[str]` | Source zones |
| `to_zones` | `list[str]` | Destination zones |
| `sources` | `list[str]` | Source addresses/groups |
| `destinations` | `list[str]` | Destination addresses/groups |
| `applications` | `list[str]` | Application objects |
| `services` | `list[str]` | Service objects |
| `profile_setting` | `ProfileSetting` | Attached security profiles |
| `is_any_any` | `bool` (property) | `True` if active rule allows any/any/any/any |

### Security Profiles

All profile methods accept an optional `vsys` argument (default `"vsys1"`).

| Method | Returns | Description |
|---|---|---|
| `antispyware_profiles(vsys)` | `list[AntispywareProfile]` | Anti-Spyware profiles with sinkhole config |
| `vulnerability_profiles(vsys)` | `list[VulnerabilityProfile]` | Vulnerability Protection profiles |
| `wildfire_profiles(vsys)` | `list[WildfireProfile]` | WildFire Analysis profiles with analysis type |
| `url_filtering_profiles(vsys)` | `list[URLFilteringProfile]` | URL Filtering profiles with blocked categories |

---

## CIS Palo Alto Firewall 11 Benchmark v1.2.0 -- Complete Controls Table

**79 controls** across 8 sections. 62 Automated, 17 Manual.

Assessment status key:
- **A** = Automated (can be fully validated from config export)
- **M** = Manual (requires human verification or runtime state)

Config-assessable key:
- **Yes** = Can be checked from XML config export alone
- **Partial** = Some aspects assessable from config, but full check needs runtime state
- **No** = Requires live access, external system verification, or runtime state

### Section 1 -- Device Setup (26 controls)

#### 1.1 General Settings

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 1.1.1.1 | Syslog logging should be configured | L1 | A | Yes |
| 1.1.1.2 | SNMPv3 traps should be configured | L2 | A | Yes |
| 1.1.2 | Ensure 'Login Banner' is set | L1 | A | Yes |
| 1.1.3 | Ensure 'Enable Log on High DP Load' is enabled | L1 | A | Yes |

#### 1.2 Management Interface Settings

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 1.2.1 | Ensure 'Permitted IP Addresses' is set to those necessary for device management | L1 | M | Partial |
| 1.2.2 | Ensure 'Permitted IP Addresses' is set for all management profiles where SSH, HTTPS, or SNMP is enabled | L1 | M | Partial |
| 1.2.3 | Ensure HTTP and Telnet options are disabled for the management interface | L1 | A | Yes |
| 1.2.4 | Ensure HTTP and Telnet options are disabled for all management profiles | L1 | M | Yes |
| 1.2.5 | Ensure valid certificate is set for browser-based administrator interface | L2 | M | Partial |

#### 1.3 Minimum Password Requirements

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 1.3.1 | Ensure 'Minimum Password Complexity' is enabled | L1 | A | Yes |
| 1.3.2 | Ensure 'Minimum Length' is greater than or equal to 12 | L1 | A | Yes |
| 1.3.3 | Ensure 'Minimum Uppercase Letters' is greater than or equal to 1 | L1 | A | Yes |
| 1.3.4 | Ensure 'Minimum Lowercase Letters' is greater than or equal to 1 | L1 | A | Yes |
| 1.3.5 | Ensure 'Minimum Numeric Letters' is greater than or equal to 1 | L1 | A | Yes |
| 1.3.6 | Ensure 'Minimum Special Characters' is greater than or equal to 1 | L1 | A | Yes |
| 1.3.7 | Ensure 'Required Password Change Period' is less than or equal to 90 days | L1 | A | Yes |
| 1.3.8 | Ensure 'New Password Differs By Characters' is greater than or equal to 3 | L1 | A | Yes |
| 1.3.9 | Ensure 'Prevent Password Reuse Limit' is set to 24 or more passwords | L1 | A | Yes |
| 1.3.10 | Ensure 'Password Profiles' do not exist | L1 | A | Yes |

#### 1.4 Authentication Settings (for Device Mgmt)

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 1.4.1 | Ensure 'Idle timeout' is less than or equal to 10 minutes for device management | L1 | A | Yes |
| 1.4.2 | Ensure 'Failed Attempts' and 'Lockout Time' for Authentication Profile are properly configured | L1 | A | Yes |

#### 1.5 SNMP Polling Settings

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 1.5.1 | Ensure 'V3' is selected for SNMP polling | L1 | A | Yes |

#### 1.6 Device Services Settings

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 1.6.1 | Ensure 'Verify Update Server Identity' is enabled | L1 | A | Yes |
| 1.6.2 | Ensure redundant NTP servers are configured appropriately | L1 | A | Yes |
| 1.6.3 | Ensure that the Certificate Securing Remote Access VPNs is Valid | L2 | M | Partial |

#### 1.7 VPN Settings

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 1.7.1 | Enabling Post-Quantum (PQ) on IKEv2 VPNs | L2 | M | Partial |

### Section 2 -- User Identification (8 controls)

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 2.1 | Ensure that IP addresses are mapped to usernames | L2 | A | Partial |
| 2.2 | Ensure that WMI probing is disabled | L2 | A | Yes |
| 2.3 | Ensure that User-ID is only enabled for internal trusted interfaces | L1 | A | Yes |
| 2.4 | Ensure that 'Include/Exclude Networks' is used if User-ID is enabled | L1 | A | Yes |
| 2.5 | Ensure that the User-ID Agent has minimal permissions if User-ID is enabled | L1 | M | No |
| 2.6 | Ensure that the User-ID service account does not have interactive logon rights | L1 | A | No |
| 2.7 | Ensure remote access capabilities for the User-ID service account are forbidden | L1 | M | No |
| 2.8 | Ensure that security policies restrict User-ID Agent traffic from crossing into untrusted zones | L1 | A | Yes |

### Section 3 -- High Availability (3 controls)

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 3.1 | Ensure a fully-synchronized High Availability peer is configured | L1 | A | Yes |
| 3.2 | Ensure 'High Availability' requires Link Monitoring and/or Path Monitoring | L1 | A | Yes |
| 3.3 | Ensure 'Passive Link State' and 'Preemptive' are configured appropriately | L1 | A | Yes |

### Section 4 -- Dynamic Updates (2 controls)

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 4.1 | Ensure 'Antivirus Update Schedule' is set to download and install updates hourly | L1 | A | Yes |
| 4.2 | Ensure 'Applications and Threats Update Schedule' is set to download and install updates at daily or shorter intervals | L1 | A | Yes |

### Section 5 -- WildFire (8 controls)

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 5.1 | Ensure that WildFire file size upload limits are maximized | L1 | A | Yes |
| 5.2 | Ensure a WildFire Analysis profile is enabled for all security policies | L1 | A | Yes |
| 5.3 | Ensure forwarding of decrypted content to WildFire is enabled | L1 | A | Yes |
| 5.4 | Ensure all WildFire session information settings are enabled | L1 | A | Yes |
| 5.5 | Ensure alerts are enabled for malicious files detected by WildFire | L1 | A | Yes |
| 5.6 | Ensure 'WildFire Update Schedule' is set to download and install updates in real-time | L1 | A | Yes |
| 5.7 | Choosing WildFire public cloud region | L2 | M | Yes |
| 5.8 | Ensure that 'Inline Cloud Analysis' on WildFire profiles is enabled | L1 | M | Yes |

### Section 6 -- Security Profiles (25 controls)

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 6.1 | Ensure that antivirus profiles are set to reset-both on all decoders except 'imap' and 'pop3' | L1 | A | Yes |
| 6.2 | Ensure a secure antivirus profile is applied to all relevant security policies | L1 | M | Yes |
| 6.3 | Ensure an anti-spyware profile is configured to block on specified spyware severity levels, categories, and threats | L1 | A | Yes |
| 6.4 | Ensure DNS sinkholing is configured on all anti-spyware profiles in use | L1 | A | Yes |
| 6.5 | Ensure a secure anti-spyware profile is applied to all security policies permitting traffic to the Internet | L1 | A | Yes |
| 6.6 | Ensure a Vulnerability Protection Profile is set to block attacks against critical and high vulnerabilities | L1 | A | Yes |
| 6.7 | Ensure a secure Vulnerability Protection Profile is applied to all security rules allowing traffic | L1 | A | Yes |
| 6.8 | Ensure that PAN-DB URL Filtering is used | L1 | A | Partial |
| 6.9 | Ensure that URL Filtering uses the action of "block" or "override" on the URL categories | L1 | A | Yes |
| 6.10 | Ensure that access to every URL is logged | L1 | A | Yes |
| 6.11 | Ensure all HTTP Header Logging options are enabled | L1 | A | Yes |
| 6.12 | Ensure secure URL filtering is enabled for all security policies allowing traffic to the Internet | L1 | A | Yes |
| 6.13 | Ensure alerting after a threshold of credit card or Social Security numbers is detected is enabled | L1 | A | Yes |
| 6.14 | Ensure a secure Data Filtering profile is applied to all security policies allowing traffic to or from the Internet | L1 | A | Yes |
| 6.15 | Ensure that a Zone Protection Profile with an enabled SYN Flood Action of SYN Cookies is attached to all untrusted zones | L1 | A | Yes |
| 6.16 | Ensure that a Zone Protection Profile with tuned Flood Protection settings enabled for all flood types is attached to all untrusted zones | L2 | A | Yes |
| 6.17 | Ensure that all zones have Zone Protection Profiles with all Reconnaissance Protection settings enabled, tuned, and set to appropriate actions | L1 | A | Yes |
| 6.18 | Ensure all zones have Zone Protection Profiles that drop specially crafted packets | L1 | A | Yes |
| 6.19 | Ensure that User Credential Submission uses the action of "block" or "continue" on the URL categories | L1 | A | Yes |
| 6.20 | Ensure that 'WildFire Inline ML Action' on antivirus profiles are set to reset-both on all decoders except 'imap' and 'pop3' | L1 | M | Yes |
| 6.21 | Ensure that 'WildFire Inline ML' on antivirus profiles are set to enable for all file types | L1 | A | Yes |
| 6.22 | Ensure that 'Inline Cloud Analysis' on Vulnerability Protection profiles are enabled if 'Advanced Threat Prevention' is available | L1 | A | Yes |
| 6.23 | Ensure that 'Cloud Inline Categorization' on URL Filtering profiles are enabled if 'Advanced Threat Prevention' is available | L1 | A | Yes |
| 6.24 | Ensure that 'Inline Cloud Analysis' on Anti-Spyware profiles are enabled if 'Advanced Threat Prevention' is available | L1 | M | Yes |
| 6.25 | Ensure that 'DNS Policies' is configured on Anti-Spyware profiles if 'DNS Security' license is available | L1 | M | Yes |

### Section 7 -- Security Policies (4 controls)

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 7.1 | Ensure application security policies exist when allowing traffic from an untrusted zone to a more trusted zone | L2 | A | Yes |
| 7.2 | Ensure 'Service setting of ANY' in a security policy allowing traffic does not exist | L1 | A | Yes |
| 7.3 | Ensure 'Security Policy' denying any/all traffic to/from IP addresses on Trusted Threat Intelligence Sources Exists | L1 | A | Yes |
| 7.4 | Ensure that logging is enabled on built-in default security policies | L1 | M | Yes |

### Section 8 -- Decryption (3 controls)

| CIS ID | Title | Level | A/M | Config-Assessable |
|---|---|---|---|---|
| 8.1 | Ensure 'SSL Forward Proxy Policy' for traffic destined to the Internet is configured | L1 | A | Yes |
| 8.2 | Ensure 'SSL Inbound Inspection' is required for all untrusted traffic destined for servers using SSL or TLS | L1 | M | Yes |
| 8.3 | Ensure that the Certificate used for Decryption is Trusted | L2 | M | Partial |

---

## Controls Not Assessable From Config Export Alone

The following controls require access to external systems (e.g., Active Directory)
or runtime state that is not present in the XML configuration export:

| CIS ID | Title | Reason |
|---|---|---|
| 2.5 | User-ID Agent has minimal permissions | Requires AD group membership verification |
| 2.6 | User-ID service account no interactive logon | Requires AD Group Policy / Managed Service Account verification |
| 2.7 | User-ID service account remote access forbidden | Requires AD and VPN/remote access system verification |

All other controls (76 of 79) are fully or partially assessable from the XML
config export.

---

## Parser Coverage by CIS Section

The following table shows which parser methods map to which CIS sections,
and identifies gaps where new parser accessors are needed.

| CIS Section | Parser Method(s) Available | Gaps / New Accessors Needed |
|---|---|---|
| 1.1 General (syslog, SNMP, banner, DP load) | `syslog_servers()`, `login_banner`, `management_services()` | SNMP trap profiles, log-on-high-dp-load setting, SNMP server profiles |
| 1.2 Management Interface | `management_services()` | Permitted IP addresses, interface management profiles, SSL/TLS service profile |
| 1.3 Password Requirements | `password_complexity()` | Password change period, password differ count, password reuse limit, password profiles |
| 1.4 Authentication Settings | `idle_timeout`, `admin_lockout()` | Authentication profile failed attempts/lockout (in profile, not global) |
| 1.5 SNMP Polling | -- | SNMP setup version (V2c vs V3) |
| 1.6 Device Services | `ntp_servers()` | Verify Update Server Identity, VPN certificate validation |
| 1.7 VPN Settings | -- | IKE gateway PQ PPK settings |
| 2.x User Identification | -- | User-ID agent config, WMI probing, zone User-ID enable, include/exclude networks |
| 3.x High Availability | -- | HA peer config, link/path monitoring, passive link state, preemptive |
| 4.x Dynamic Updates | -- | Update schedule (AV, App+Threats) |
| 5.x WildFire | `wildfire_profiles()` | WildFire general settings (file sizes, session info), update schedule, decrypted content forwarding, log forwarding for WF alerts |
| 6.x Security Profiles | `antispyware_profiles()`, `vulnerability_profiles()`, `url_filtering_profiles()`, `wildfire_profiles()` | AV profile decoder actions, anti-spyware signature policies, zone protection profiles, data filtering profiles, credential submission settings, inline ML/cloud analysis settings |
| 7.x Security Policies | `security_rules()` | Application-specific rule validation, service=ANY detection, threat intel EDL rules, default policy logging |
| 8.x Decryption | -- | Decryption policy rules, SSL/TLS profiles, certificate trust chain |

---

## Implementation Priority

Based on config-assessability and security impact, the recommended
implementation order for check functions is:

**Tier 1 -- High impact, fully assessable from config (implement first):**
- 1.2.3 HTTP/Telnet disabled on management interface
- 1.3.1-1.3.10 All password complexity controls
- 1.4.1 Idle timeout
- 1.4.2 Failed attempts / lockout
- 1.1.2 Login banner
- 7.2 No service=ANY on allow rules
- 6.1 Antivirus profile decoder actions
- 6.4 DNS sinkholing
- 6.6-6.7 Vulnerability Protection profiles

**Tier 2 -- Important, assessable from config:**
- 1.1.1.1 Syslog logging configured
- 1.6.2 Redundant NTP servers
- 4.1-4.2 Dynamic update schedules
- 5.1-5.6 WildFire settings
- 6.3 Anti-spyware blocking config
- 6.9-6.12 URL filtering controls
- 6.15-6.18 Zone protection profiles
- 7.3 Threat intelligence EDL deny rules
- 8.1 SSL Forward Proxy policy

**Tier 3 -- Assessable but lower priority or L2:**
- 1.1.1.2 SNMPv3 traps
- 1.5.1 SNMP V3 polling
- 2.x User-ID controls (config-assessable ones)
- 3.x HA controls
- 6.13-6.14 Data filtering
- 6.19-6.25 Advanced threat prevention / inline ML controls

---

## Error Handling

| Exception | When raised |
|---|---|
| `PANOSConfigError` | File not found, invalid XML, or missing `<config>` root |

The parser degrades gracefully on missing config elements -- methods return
empty strings, empty lists, or `None` rather than raising. This handles
partially configured or minimally provisioned devices without crashing.

---

## Supported PAN-OS Versions

Tested against PAN-OS 10.x and 11.x exports.
PAN-OS 9.x and 8.x are expected to work but have not been explicitly tested.

If you encounter a parsing issue on an older version, open an issue with a
sanitized config snippet and the full error message.
