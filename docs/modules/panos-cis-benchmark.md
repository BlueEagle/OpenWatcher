# Module: PAN-OS CIS Benchmark (`panos.cis_benchmark`)

Assesses a Palo Alto Networks firewall configuration against the
[CIS Palo Alto Firewall Benchmark](https://www.cisecurity.org/benchmark/palo_alto_networks).

Works entirely from a configuration export (XML file). No live connection to
the firewall is required.

---

## How It Works

```
running-config.xml
      │
      ▼
 PANOSConfig          ← parser reads and structures the XML
      │
      ▼
 CIS check functions  ← each function tests one control, returns Finding or None
      │
      ▼
 list[Finding]        ← structured results with severity, evidence, remediation
```

The parser and the checks are intentionally separate. If you want to inspect
config data without running checks — for scripting, debugging, or building your
own rules — use the parser directly.

---

## Prerequisites

- Python ≥ 3.11
- A PAN-OS running configuration export (`running-config.xml`)
- OpenWatcher installed: `pip install -e ".[dev]"` from the repo root

See [docs/guides/exporting-panos-config.md](../guides/exporting-panos-config.md)
for step-by-step instructions on getting the config file from your firewall.

---

## Quickstart

### Run the CIS benchmark (Phase 1 CLI — coming soon)

```bash
openwatcher run \
  --module panos.cis_benchmark \
  --target /path/to/running-config.xml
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

`ManagementServices` fields — all `Optional[bool]`, `None` means not explicitly configured:

| Field | What `True` means |
|---|---|
| `http_disabled` | HTTP management is off |
| `https_disabled` | HTTPS management is off |
| `telnet_disabled` | Telnet is off |
| `ssh_disabled` | SSH is off |
| `snmp_disabled` | SNMP is off |
| `icmp_disabled` | ICMP to mgmt interface is off |

> `None` vs `False` matters: PAN-OS may simply omit a `<disable-X>no</disable-X>` element
> when a service is enabled by default. `None` means the element was absent — treat it
> as **enabled** in your checks.

### Authentication

| Method | Returns | Description |
|---|---|---|
| `password_complexity()` | `PasswordComplexity` | All complexity policy fields |
| `administrators()` | `list[Administrator]` | Every admin account with role and auth profile |

`PasswordComplexity` fields (all `Optional` — `None` means not configured):

| Field | Type | CIS relevance |
|---|---|---|
| `enabled` | `bool` | Complexity enforcement is on |
| `minimum_length` | `int` | CIS requires ≥ 8 (recommended ≥ 12) |
| `minimum_uppercase` | `int` | At least 1 uppercase |
| `minimum_lowercase` | `int` | At least 1 lowercase |
| `minimum_numeric` | `int` | At least 1 digit |
| `minimum_special` | `int` | At least 1 special character |
| `block_repeated_characters` | `int` | Blocks runs of the same character |
| `password_history_count` | `int` | Prevents password reuse |
| `block_username_inclusion` | `bool` | Password cannot contain username |

`Administrator` fields:

| Field | Type | Description |
|---|---|---|
| `name` | `str` | Admin account name |
| `role` | `str` | `superuser`, `superreader`, `devicereader`, custom role name |
| `auth_profile` | `str` | Named auth profile (empty = local password only) |
| `has_password_hash` | `bool` | `True` if a local password hash exists in config |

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

`ProfileSetting` fields:

| Field | Type | Description |
|---|---|---|
| `group` | `str` | Profile group name (if rule uses a group) |
| `antivirus` | `str` | Antivirus profile name |
| `antispyware` | `str` | Anti-Spyware profile name |
| `vulnerability` | `str` | Vulnerability Protection profile name |
| `url_filtering` | `str` | URL Filtering profile name |
| `wildfire` | `str` | WildFire Analysis profile name |
| `has_any_profile` | `bool` (property) | `True` if any profile or group is attached |

### Security Profiles

All profile methods accept an optional `vsys` argument (default `"vsys1"`).
Profiles are checked at vsys scope first, then shared scope.

| Method | Returns | Description |
|---|---|---|
| `antispyware_profiles(vsys)` | `list[AntispywareProfile]` | Anti-Spyware profiles with sinkhole config |
| `vulnerability_profiles(vsys)` | `list[VulnerabilityProfile]` | Vulnerability Protection profiles |
| `wildfire_profiles(vsys)` | `list[WildfireProfile]` | WildFire Analysis profiles with analysis type |
| `url_filtering_profiles(vsys)` | `list[URLFilteringProfile]` | URL Filtering profiles with blocked categories |

`AntispywareProfile` fields:

| Field | Type | Description |
|---|---|---|
| `name` | `str` | Profile name |
| `sinkholing_enabled` | `bool` | DNS sinkholing is configured |
| `sinkhole_ipv4` | `str` | IPv4 sinkhole address |
| `sinkhole_ipv6` | `str` | IPv6 sinkhole address |

---

## CIS Benchmark Controls

The following CIS controls are implemented (or planned) in this module.
Controls marked **✓** are available in the current release.

### Section 1 — Management Plane

| Control | Title | Severity | Status |
|---|---|---|---|
| 1.1 | Ensure HTTP is disabled on the management interface | High | Planned |
| 1.2 | Ensure Telnet is disabled on the management interface | High | Planned |
| 1.3 | Ensure SSH is the only enabled management protocol | Medium | Planned |
| 1.4 | Ensure a login banner is configured | Low | Planned |
| 1.5 | Ensure session idle timeout is 10 minutes or less | Medium | Planned |
| 1.6 | Ensure admin lockout is configured (≤5 attempts) | High | Planned |
| 1.7 | Ensure at least two NTP servers are configured | Medium | Planned |
| 1.8 | Ensure syslog logging is configured | High | Planned |

### Section 2 — Authentication

| Control | Title | Severity | Status |
|---|---|---|---|
| 2.1 | Ensure password complexity is enabled | High | Planned |
| 2.2 | Ensure minimum password length is at least 12 characters | Medium | Planned |
| 2.3 | Ensure password history is enforced | Medium | Planned |
| 2.4 | Ensure admin accounts use an authentication profile | Medium | Planned |
| 2.5 | Ensure the default "admin" account is not used | High | Planned |

### Section 3 — Logging and Monitoring

| Control | Title | Severity | Status |
|---|---|---|---|
| 3.1 | Ensure a syslog server is configured | High | Planned |
| 3.2 | Ensure security rules have a log forwarding profile | Medium | Planned |

### Section 4 — Threat Prevention

| Control | Title | Severity | Status |
|---|---|---|---|
| 4.1 | Ensure Vulnerability Protection profile is applied to all allow rules | High | Planned |
| 4.2 | Ensure Anti-Spyware profile is applied to all allow rules | High | Planned |
| 4.3 | Ensure DNS sinkholing is enabled in Anti-Spyware profiles | Medium | Planned |
| 4.4 | Ensure WildFire analysis is set to public-cloud or private-cloud | High | Planned |
| 4.5 | Ensure URL Filtering profile is applied to outbound rules | Medium | Planned |

### Section 5 — Network Security

| Control | Title | Severity | Status |
|---|---|---|---|
| 5.1 | Ensure no active any/any/allow rules exist | Critical | Planned |
| 5.2 | Ensure security rules without a profile are reviewed | Medium | Planned |

---

## Error Handling

| Exception | When raised |
|---|---|
| `PANOSConfigError` | File not found, invalid XML, or missing `<config>` root |

The parser degrades gracefully on missing config elements — methods return
empty strings, empty lists, or `None` rather than raising. This handles
partially configured or minimally provisioned devices without crashing.

---

## Supported PAN-OS Versions

Tested against PAN-OS 10.x and 11.x exports.
PAN-OS 9.x and 8.x are expected to work but have not been explicitly tested.

If you encounter a parsing issue on an older version, open an issue with a
sanitized config snippet and the full error message.
