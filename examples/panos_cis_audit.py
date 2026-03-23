"""
Standalone PAN-OS CIS Benchmark audit script.

Runs a broad set of CIS Palo Alto Firewall 11 Benchmark v1.2.0 checks across
all eight benchmark sections directly against a running-config.xml export, then
writes a Markdown report to ~/Downloads/panos_report.md.

Sections covered:
  1 — Device Setup (management services, password policy, NTP, syslog)
  2 — User Identification (WMI probing, admin inventory)
  3 — High Availability (HA peer, session sync, monitoring, passive-link-state)
  4 — Dynamic Updates (AV, App+Threats schedules)
  5 — WildFire (analysis profiles, decrypted-content forwarding, update schedule)
  6 — Security Profiles (AV decoder actions, anti-spyware sinkholing,
                          URL filtering categories, zone protection)
  7 — Security Policies (app=any, service=any, any/any allow, no-profile rules)
  8 — Decryption (SSL Forward Proxy, SSL Inbound Inspection)

Usage:
    python examples/panos_cis_audit.py /path/to/running-config.xml

See docs/modules/panos-cis-benchmark.md for the full parser reference and
docs/guides/exporting-panos-config.md for how to obtain the config export.
"""

import os
import sys
from datetime import datetime

from openwatcher.modules.panos.parser import PANOSConfig

config_path = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("../merged-running-config.xml")
config = PANOSConfig.from_file(config_path)

findings = []  # list of dicts


def check(cis_id, family, name, severity, passed, observed, expected, remediation):
    findings.append({
        "cis_id":      cis_id,
        "family":      family,
        "name":        name,
        "severity":    severity,
        "status":      "PASS" if passed else "FAIL",
        "observed":    str(observed),
        "expected":    str(expected),
        "remediation": remediation,
    })


def _resolve(field, item):
    """Return field(item) if callable, else field as-is."""
    return field(item) if callable(field) else field


# ── Pre-compute shared objects ─────────────────────────────────────────────────
svc            = config.management_services()
lockout        = config.admin_lockout()
pc             = config.password_complexity()
ntp            = config.ntp_servers()
syslog         = config.syslog_servers()
admins         = list(config.administrators())
security_rules = list(config.security_rules())
anti_spyware   = list(config.antispyware_profiles())
wildfire_profs = list(config.wildfire_profiles())
av_profiles    = list(config.antivirus_profiles())
url_profiles   = list(config.url_filtering_profiles())
ha             = config.ha_config()
uid            = config.userid_config()
schedules      = config.update_schedules()
wf_settings    = config.wildfire_settings()
decryption     = list(config.decryption_rules())
zone_assign    = config.zone_protection_assignments()

av_sched      = next((s for s in schedules if s.update_type == "anti-virus"), None)
threats_sched = next((s for s in schedules if s.update_type == "threats"), None)
wf_sched      = next((s for s in schedules if s.update_type == "wildfire"), None)

# ── Scalar checks ──────────────────────────────────────────────────────────────
# Each spec: value (already evaluated), passes(v)->bool, observed(v)->str
SCALAR_CHECKS = [

    # ── Section 1: Device Setup ──────────────────────────────────────────────
    dict(cis_id="1.1.1.1", family="Device Setup", severity="HIGH",
         name="Syslog logging configured",
         value=syslog, passes=bool,
         observed=lambda v: f"{len(v)} syslog server(s) configured" if v else "none configured",
         expected="At least one syslog server configured",
         remediation=(
             "Navigate to **Device > Server Profiles > Syslog**, create a syslog server profile, "
             "then assign it under **Device > Log Settings** for all relevant log types. "
             "Commit the change."
         )),

    dict(cis_id="1.1.2", family="Device Setup", severity="LOW",
         name="Login banner configured",
         value=config.login_banner, passes=bool,
         observed=lambda v: f'"{v}"' if v else "not set",
         expected="Non-empty authorized-use-only banner",
         remediation=(
             "Navigate to **Device > Setup > Management > General Settings** and populate the "
             "'Login Banner' field (e.g., 'Authorized use only. Unauthorized access is prohibited "
             "and monitored.'). Commit the change."
         )),

    dict(cis_id="1.2.3-http", family="Device Setup", severity="HIGH",
         name="HTTP management interface disabled",
         value=svc.http_disabled, passes=bool,
         observed=lambda v: f"HTTP disabled = {v}", expected="HTTP disabled = True",
         remediation=(
             "Navigate to **Device > Setup > Management > Management Interface Settings** "
             "and uncheck 'HTTP'. Commit the change."
         )),

    dict(cis_id="1.2.3-telnet", family="Device Setup", severity="HIGH",
         name="Telnet management interface disabled",
         value=svc.telnet_disabled, passes=bool,
         observed=lambda v: f"Telnet disabled = {v}", expected="Telnet disabled = True",
         remediation=(
             "Navigate to **Device > Setup > Management > Management Interface Settings** "
             "and uncheck 'Telnet'. Commit the change."
         )),

    dict(cis_id="1.3.1", family="Device Setup", severity="HIGH",
         name="Password complexity enforcement enabled",
         value=pc.enabled, passes=bool,
         observed=lambda v: f"enabled = {v}", expected="enabled = True",
         remediation=(
             "Navigate to **Device > Setup > Management > Password Complexity** and enable "
             "password complexity enforcement. Commit the change."
         )),

    dict(cis_id="1.3.2", family="Device Setup", severity="HIGH",
         name="Minimum password length >= 12 characters",
         value=pc.minimum_length, passes=lambda v: v is not None and v >= 12,
         observed=lambda v: f"{v} characters" if v is not None else "not set",
         expected=">= 12 characters",
         remediation=(
             "Navigate to **Device > Setup > Management > Password Complexity** and set "
             "'Minimum Length' to 12 or more. Commit the change."
         )),

    dict(cis_id="1.3.3", family="Device Setup", severity="MEDIUM",
         name="Minimum uppercase letters >= 1",
         value=pc.minimum_uppercase, passes=lambda v: v is not None and v >= 1,
         observed=lambda v: f"{v}" if v is not None else "not set",
         expected=">= 1",
         remediation=(
             "Navigate to **Device > Setup > Management > Password Complexity** and set "
             "'Minimum Uppercase Letters' to 1 or more. Commit the change."
         )),

    dict(cis_id="1.3.4", family="Device Setup", severity="MEDIUM",
         name="Minimum lowercase letters >= 1",
         value=pc.minimum_lowercase, passes=lambda v: v is not None and v >= 1,
         observed=lambda v: f"{v}" if v is not None else "not set",
         expected=">= 1",
         remediation=(
             "Navigate to **Device > Setup > Management > Password Complexity** and set "
             "'Minimum Lowercase Letters' to 1 or more. Commit the change."
         )),

    dict(cis_id="1.3.5", family="Device Setup", severity="MEDIUM",
         name="Minimum numeric characters >= 1",
         value=pc.minimum_numeric, passes=lambda v: v is not None and v >= 1,
         observed=lambda v: f"{v}" if v is not None else "not set",
         expected=">= 1",
         remediation=(
             "Navigate to **Device > Setup > Management > Password Complexity** and set "
             "'Minimum Numeric Letters' to 1 or more. Commit the change."
         )),

    dict(cis_id="1.3.6", family="Device Setup", severity="MEDIUM",
         name="Minimum special characters >= 1",
         value=pc.minimum_special, passes=lambda v: v is not None and v >= 1,
         observed=lambda v: f"{v}" if v is not None else "not set",
         expected=">= 1",
         remediation=(
             "Navigate to **Device > Setup > Management > Password Complexity** and set "
             "'Minimum Special Characters' to 1 or more. Commit the change."
         )),

    dict(cis_id="1.3.9", family="Device Setup", severity="MEDIUM",
         name="Password reuse limit >= 24 passwords",
         value=pc.password_history_count, passes=lambda v: v is not None and v >= 24,
         observed=lambda v: f"{v} passwords" if v is not None else "not set",
         expected=">= 24 passwords",
         remediation=(
             "Navigate to **Device > Setup > Management > Password Complexity** and set "
             "'Prevent Password Reuse Limit' to 24 or more. Commit the change."
         )),

    dict(cis_id="1.4.1", family="Device Setup", severity="MEDIUM",
         name="Admin session idle timeout <= 10 minutes",
         value=config.idle_timeout, passes=lambda v: v is not None and v <= 10,
         observed=lambda v: f"{v} minutes" if v is not None else "not set",
         expected="<= 10 minutes",
         remediation=(
             "Navigate to **Device > Setup > Management > General Settings** and set "
             "'Idle Timeout' to 10 minutes or less. Commit the change."
         )),

    dict(cis_id="1.4.2-attempts", family="Device Setup", severity="HIGH",
         name="Admin lockout threshold: 1-5 failed attempts",
         value=lockout.failed_attempts,
         passes=lambda v: v is not None and 0 < v <= 5,
         observed=lambda v: f"{v} attempts" if v is not None else "not set",
         expected="1 – 5 failed attempts",
         remediation=(
             "Navigate to **Device > Setup > Management > Authentication Settings** and set "
             "'Failed Attempts' to a value between 1 and 5. Commit the change."
         )),

    dict(cis_id="1.4.2-lockout", family="Device Setup", severity="HIGH",
         name="Admin lockout duration >= 30 minutes",
         value=lockout.lockout_time, passes=lambda v: v is not None and v >= 30,
         observed=lambda v: f"{v} minutes" if v is not None else "not set",
         expected=">= 30 minutes",
         remediation=(
             "Navigate to **Device > Setup > Management > Authentication Settings** and set "
             "'Lockout Time' to 30 minutes or more. Commit the change."
         )),

    dict(cis_id="1.6.2-primary", family="Device Setup", severity="MEDIUM",
         name="Primary NTP server configured",
         value=ntp.primary, passes=bool,
         observed=lambda v: v or "not set", expected="A valid NTP server address",
         remediation=(
             "Navigate to **Device > Setup > Services** and configure a primary NTP server. "
             "Accurate time is required for log integrity, certificate validation, and "
             "forensic correlation. Commit the change."
         )),

    dict(cis_id="1.6.2-secondary", family="Device Setup", severity="LOW",
         name="Secondary NTP server configured",
         value=ntp.secondary, passes=bool,
         observed=lambda v: v or "not set", expected="A valid secondary NTP server address",
         remediation=(
             "Navigate to **Device > Setup > Services** and configure a secondary NTP server "
             "for redundancy. Commit the change."
         )),

    # ── Section 2: User Identification ──────────────────────────────────────
    dict(cis_id="2.2", family="User Identification", severity="HIGH",
         name="WMI probing disabled",
         value=uid.wmi_probing_enabled,
         passes=lambda v: v is not True,
         observed=lambda v: f"WMI probing = {v}" if v is not None else "WMI probing = not configured",
         expected="WMI probing = False or not configured",
         remediation=(
             "Navigate to **Device > User Identification > User Mapping**, open the "
             "'Palo Alto Networks User-ID Agent Setup' tab, and uncheck 'WMI Probing'. "
             "Use the User-ID Agent instead for domain user mapping. Commit the change."
         )),

    # ── Section 3: High Availability ────────────────────────────────────────
    dict(cis_id="3.1", family="High Availability", severity="MEDIUM",
         name="HA configured with session synchronization",
         value=ha, passes=lambda h: h.enabled and h.session_sync_enabled,
         observed=lambda h: f"enabled={h.enabled}, session_sync={h.session_sync_enabled}",
         expected="HA enabled = True, session_sync = True",
         remediation=(
             "Navigate to **Device > High Availability** and configure an HA peer. "
             "Under **Device > High Availability > Session Synchronization**, enable "
             "session synchronization. Commit the change."
         )),

    dict(cis_id="3.2", family="High Availability", severity="MEDIUM",
         name="HA link or path monitoring configured",
         value=ha,
         passes=lambda h: not h.enabled or h.link_monitoring_enabled or h.path_monitoring_enabled,
         observed=lambda h: (
             f"link_monitoring={h.link_monitoring_enabled}, path_monitoring={h.path_monitoring_enabled}"
             if h.enabled else "HA not configured (N/A)"
         ),
         expected="At least one of link monitoring or path monitoring enabled",
         remediation=(
             "Navigate to **Device > High Availability > Detection** and enable "
             "Link Monitoring and/or Path Monitoring to trigger failover on "
             "link-level or path-level failures. Commit the change."
         )),

    dict(cis_id="3.3", family="High Availability", severity="MEDIUM",
         name="HA passive link state = auto and preemptive disabled",
         value=ha,
         passes=lambda h: not h.enabled or (
             h.passive_link_state in ("auto", "") and not h.preemptive
         ),
         observed=lambda h: (
             f"passive_link_state={h.passive_link_state!r}, preemptive={h.preemptive}"
             if h.enabled else "HA not configured (N/A)"
         ),
         expected="passive_link_state = 'auto', preemptive = False",
         remediation=(
             "Navigate to **Device > High Availability > Active/Passive Settings** and set "
             "'Passive Link State' to 'Auto'. Disable 'Preemptive' to avoid unnecessary "
             "failover oscillation. Commit the change."
         )),

    # ── Section 4: Dynamic Updates ───────────────────────────────────────────
    dict(cis_id="4.1-recurrence", family="Dynamic Updates", severity="HIGH",
         name="Antivirus update recurrence = hourly",
         value=av_sched,
         passes=lambda s: s is not None and s.recurrence == "hourly",
         observed=lambda s: f"recurrence = {s.recurrence!r}" if s else "no schedule configured",
         expected="recurrence = 'hourly'",
         remediation=(
             "Navigate to **Device > Dynamic Updates**, click the gear icon next to "
             "'Antivirus', and set recurrence to 'Hourly'. Commit the change."
         )),

    dict(cis_id="4.1-action", family="Dynamic Updates", severity="MEDIUM",
         name="Antivirus update action = download-and-install",
         value=av_sched,
         passes=lambda s: s is not None and s.action == "download-and-install",
         observed=lambda s: f"action = {s.action!r}" if s else "no schedule configured",
         expected="action = 'download-and-install'",
         remediation=(
             "Navigate to **Device > Dynamic Updates**, click the gear icon next to "
             "'Antivirus', and set action to 'Download And Install'. Commit the change."
         )),

    dict(cis_id="4.2", family="Dynamic Updates", severity="HIGH",
         name="App+Threats update recurrence = daily or shorter",
         value=threats_sched,
         passes=lambda s: s is not None and s.recurrence in {
             "hourly", "daily", "every-30-mins", "real-time"
         },
         observed=lambda s: f"recurrence = {s.recurrence!r}" if s else "no schedule configured",
         expected="hourly, daily, every-30-mins, or real-time",
         remediation=(
             "Navigate to **Device > Dynamic Updates**, click the gear icon next to "
             "'Applications and Threats', and set recurrence to 'Daily' or shorter. "
             "Commit the change."
         )),

    # ── Section 5: WildFire ──────────────────────────────────────────────────
    dict(cis_id="5.3", family="WildFire", severity="HIGH",
         name="WildFire decrypted content forwarding enabled",
         value=wf_settings.allow_forward_decrypted_content,
         passes=lambda v: v is True,
         observed=lambda v: f"allow_forward_decrypted_content = {v}",
         expected="allow_forward_decrypted_content = True",
         remediation=(
             "Navigate to **Device > Setup > WildFire** and enable "
             "'Allow Forwarding of Decrypted Content'. Without this, WildFire cannot "
             "analyse the majority of traffic (typically 70-80% encrypted). Commit the change."
         )),

    dict(cis_id="5.6", family="WildFire", severity="HIGH",
         name="WildFire update schedule = real-time",
         value=wf_sched,
         passes=lambda s: s is not None and s.recurrence == "real-time",
         observed=lambda s: f"recurrence = {s.recurrence!r}" if s else "no schedule configured",
         expected="recurrence = 'real-time'",
         remediation=(
             "Navigate to **Device > Dynamic Updates**, click the gear icon next to "
             "'WildFire', and set recurrence to 'Real Time'. Commit the change."
         )),

    # ── Section 8: Decryption ────────────────────────────────────────────────
    dict(cis_id="8.1", family="Decryption", severity="HIGH",
         name="SSL Forward Proxy decryption policy configured",
         value=decryption,
         passes=lambda rules: any(r.ssl_forward_proxy and not r.disabled for r in rules),
         observed=lambda rules: (
             f"{sum(1 for r in rules if r.ssl_forward_proxy and not r.disabled)} "
             "active SSL Forward Proxy rule(s)"
         ),
         expected="At least one active SSL Forward Proxy decryption rule",
         remediation=(
             "Navigate to **Policies > Decryption** and create an SSL Forward Proxy rule "
             "covering outbound traffic to the Internet. Deploy the signing CA certificate "
             "to client trust stores. Without this, encrypted threats cannot be inspected. "
             "Commit the change."
         )),

    dict(cis_id="8.2", family="Decryption", severity="MEDIUM",
         name="SSL Inbound Inspection decryption policy configured",
         value=decryption,
         passes=lambda rules: any(r.ssl_inbound_inspection and not r.disabled for r in rules),
         observed=lambda rules: (
             f"{sum(1 for r in rules if r.ssl_inbound_inspection and not r.disabled)} "
             "active SSL Inbound Inspection rule(s)"
         ),
         expected="At least one active SSL Inbound Inspection decryption rule",
         remediation=(
             "Navigate to **Policies > Decryption** and create an SSL Inbound Inspection "
             "rule for internal servers accepting SSL/TLS traffic. Import the private key "
             "for each protected server. Commit the change."
         )),
]

for spec in SCALAR_CHECKS:
    v = spec["value"]
    check(spec["cis_id"], spec["family"], spec["name"], spec["severity"],
          spec["passes"](v), spec["observed"](v), spec["expected"], spec["remediation"])


# ── Collection checks (one finding per item, filtered by optional condition) ───
# name / observed / remediation / passes may be callable(item) or a plain value.

_MIN_BLOCKED_URL_CATS = {
    "command-and-control", "malware", "phishing", "proxy-avoidance-and-anonymizers"
}

FOREACH_CHECKS = [

    # ── Section 2: User Identification ──────────────────────────────────────
    dict(cis_id="2.3", family="User Identification", severity="INFO",
         items=admins,
         name=lambda a: f"Admin account inventoried: {a.name}",
         passes=lambda a: True,
         observed=lambda a: f"Role: {a.role} | Auth Profile: {a.auth_profile or 'local password'}",
         expected="Informational — review for least-privilege and stale accounts",
         remediation=(
             "Periodically review all administrator accounts. Remove stale accounts and ensure "
             "each account uses the least-privileged role necessary for its function."
         )),

    # ── Section 5: WildFire ──────────────────────────────────────────────────
    dict(cis_id="5.2", family="WildFire", severity="HIGH",
         items=[(p, r) for p in wildfire_profs for r in p.rules],
         name=lambda pair: f"WildFire analysis target in profile '{pair[0].name}', rule '{pair[1]['name']}'",
         passes=lambda pair: pair[1]["analysis"] in ("public-cloud", "private-cloud"),
         observed=lambda pair: f"analysis = {pair[1]['analysis']!r}",
         expected="'public-cloud' or 'private-cloud'",
         remediation=lambda pair: (
             f"Navigate to **Objects > Security Profiles > WildFire Analysis**, edit profile "
             f"**'{pair[0].name}'**, and set the analysis target for rule '{pair[1]['name']}' "
             "to 'public-cloud' (or 'private-cloud' if a WF-500 appliance is on-premises). "
             "Commit the change."
         )),

    # ── Section 6: Security Profiles ────────────────────────────────────────
    dict(cis_id="6.1", family="Security Profiles", severity="HIGH",
         items=av_profiles,
         name=lambda p: f"Antivirus decoder actions in profile: '{p.name}'",
         passes=lambda p: all(
             (d["action"] == "reset-both"
              if d["name"] not in ("imap", "pop3")
              else d["action"] in ("alert", "reset-both"))
             for d in p.decoders
         ) if p.decoders else False,
         observed=lambda p: (
             "; ".join(
                 f"{d['name']}:{d['action']}"
                 for d in p.decoders
                 if (d["action"] != "reset-both" if d["name"] not in ("imap", "pop3")
                     else d["action"] not in ("alert", "reset-both"))
             ) or "all decoders compliant"
         ) if p.decoders else "no decoders configured",
         expected="reset-both on all decoders (alert or reset-both on imap/pop3)",
         remediation=lambda p: (
             f"Navigate to **Objects > Security Profiles > Antivirus**, edit profile "
             f"**'{p.name}'**, and set each decoder's action to 'reset-both' "
             "(except imap/pop3 which should use 'alert'). Commit the change."
         )),

    dict(cis_id="6.4", family="Security Profiles", severity="HIGH",
         items=anti_spyware,
         name=lambda p: f"DNS sinkholing in Anti-Spyware profile: '{p.name}'",
         passes=lambda p: p.sinkholing_enabled,
         observed=lambda p: f"sinkholing_enabled = {p.sinkholing_enabled}",
         expected="sinkholing_enabled = True",
         remediation=lambda p: (
             f"Navigate to **Objects > Security Profiles > Anti-Spyware**, edit profile "
             f"**'{p.name}'**, open the 'DNS Signatures' tab, and enable DNS sinkholing. "
             "Set the sinkhole IPv4 address to 'pan-sinkhole.net' or an internal monitoring "
             "host. Commit the change."
         )),

    dict(cis_id="6.9", family="Security Profiles", severity="HIGH",
         items=url_profiles,
         name=lambda p: f"URL Filtering profile blocks required categories: '{p.name}'",
         passes=lambda p: _MIN_BLOCKED_URL_CATS.issubset(set(p.blocked_categories)),
         observed=lambda p: (
             f"Missing: {', '.join(sorted(_MIN_BLOCKED_URL_CATS - set(p.blocked_categories)))}"
             if not _MIN_BLOCKED_URL_CATS.issubset(set(p.blocked_categories))
             else f"{len(p.blocked_categories)} categories blocked (required categories present)"
         ),
         expected=f"Blocked categories include: {', '.join(sorted(_MIN_BLOCKED_URL_CATS))}",
         remediation=lambda p: (
             f"Navigate to **Objects > Security Profiles > URL Filtering**, edit profile "
             f"**'{p.name}'**, and set the action to 'block' for the categories: "
             f"{', '.join(sorted(_MIN_BLOCKED_URL_CATS))}. Commit the change."
         )),

    dict(cis_id="6.15", family="Security Profiles", severity="HIGH",
         items=list(zone_assign.items()),
         name=lambda pair: f"Zone Protection Profile assigned to zone: '{pair[0]}'",
         passes=lambda pair: bool(pair[1]),
         observed=lambda pair: f"profile = '{pair[1]}'" if pair[1] else "no profile assigned",
         expected="A Zone Protection Profile is assigned",
         remediation=lambda pair: (
             f"Navigate to **Network > Zones**, edit zone **'{pair[0]}'**, and assign a "
             "Zone Protection Profile with SYN Flood protection (using SYN Cookies), "
             "UDP/ICMP flood protection, and Reconnaissance Protection enabled. "
             "Commit the change."
         )),

    # ── Section 7: Security Policies ────────────────────────────────────────
    dict(cis_id="7.1", family="Security Policies", severity="HIGH",
         items=security_rules,
         condition=lambda rule: (
             not rule.disabled
             and rule.action == "allow"
             and "any" in rule.applications
         ),
         name=lambda rule: f"Allow rule with application=any: '{rule.name}'",
         passes=False,
         observed=lambda rule: f"Rule '{rule.name}' has application = any",
         expected="No enabled allow rules use application = any",
         remediation=lambda rule: (
             f"Navigate to **Policies > Security**, edit rule **'{rule.name}'**, and replace "
             "'any' in the Application column with explicit application objects. "
             "Use App-ID to identify what traffic the rule legitimately needs to pass. "
             "Commit the change."
         )),

    dict(cis_id="7.2", family="Security Policies", severity="HIGH",
         items=security_rules,
         condition=lambda rule: (
             not rule.disabled
             and rule.action == "allow"
             and "any" in rule.services
         ),
         name=lambda rule: f"Allow rule with service=any: '{rule.name}'",
         passes=False,
         observed=lambda rule: f"Rule '{rule.name}' has service = any",
         expected="No enabled allow rules use service = any",
         remediation=lambda rule: (
             f"Navigate to **Policies > Security**, edit rule **'{rule.name}'**, and change "
             "the Service/URL Category column from 'any' to 'application-default' (or explicit "
             "service objects if specific ports are needed). Commit the change."
         )),

    dict(cis_id="7.x-anyany", family="Security Policies", severity="HIGH",
         items=security_rules,
         condition=lambda rule: rule.is_any_any,
         name=lambda rule: f"Overly permissive any/any/allow rule: '{rule.name}'",
         passes=False,
         observed=lambda rule: (
             f"Rule '{rule.name}' allows any source, destination, and application"
         ),
         expected="No active rules allow unrestricted any/any traffic",
         remediation=lambda rule: (
             f"Navigate to **Policies > Security** and edit rule **'{rule.name}'**. "
             "Restrict source and destination zones/addresses to the minimum required scope. "
             "Specify explicit applications. Attach a security profile group. "
             "If the rule is legacy or temporary, schedule its removal. Commit the change."
         )),

    dict(cis_id="7.x-noprofile", family="Security Policies", severity="MEDIUM",
         items=security_rules,
         condition=lambda rule: (
             not rule.profile_setting.has_any_profile
             and not rule.disabled
             and rule.action == "allow"
         ),
         name=lambda rule: f"Enabled allow rule with no security profile: '{rule.name}'",
         passes=False,
         observed=lambda rule: (
             f"Rule '{rule.name}' has no security profile group or individual profiles"
         ),
         expected="All enabled allow rules reference a security profile or profile group",
         remediation=lambda rule: (
             f"Navigate to **Policies > Security**, edit rule **'{rule.name}'**, open the "
             "'Actions' tab, and attach a Security Profile Group (or configure individual "
             "profiles for Antivirus, Anti-Spyware, Vulnerability Protection, URL Filtering, "
             "and WildFire Analysis). Commit the change."
         )),
]

for spec in FOREACH_CHECKS:
    condition = spec.get("condition")
    for item in spec["items"]:
        if condition and not condition(item):
            continue
        check(
            spec["cis_id"], spec["family"],
            _resolve(spec["name"], item), spec["severity"],
            _resolve(spec["passes"], item),
            _resolve(spec["observed"], item),
            spec["expected"],
            _resolve(spec["remediation"], item),
        )

# ── Build markdown report ──────────────────────────────────────────────────────
findings.sort(key=lambda f: (f["family"], f["cis_id"]))

passed_count  = sum(1 for f in findings if f["status"] == "PASS")
failed_count  = sum(1 for f in findings if f["status"] == "FAIL")
total_count   = len(findings)
high_fails    = sum(1 for f in findings if f["status"] == "FAIL" and f["severity"] == "HIGH")
medium_fails  = sum(1 for f in findings if f["status"] == "FAIL" and f["severity"] == "MEDIUM")
low_fails     = sum(1 for f in findings if f["status"] == "FAIL" and f["severity"] == "LOW")

SEVERITY_ICON = {"HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡", "INFO": "🔵"}

lines = [
    "# PAN-OS Security Audit Report",
    "",
    f"**Device Hostname:** {config.hostname}  ",
    f"**PAN-OS Version:** {config.pan_os_version}  ",
    f"**Report Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
    "**Benchmark:** CIS Palo Alto Firewall 11 Benchmark v1.2.0  ",
    "",
    "---",
    "",
    "## Executive Summary",
    "",
    "| Metric | Count |",
    "|--------|-------|",
    f"| Total Checks Performed | {total_count} |",
    f"| ✅ Passed | {passed_count} |",
    f"| ❌ Failed | {failed_count} |",
    f"| 🔴 High Severity Failures | {high_fails} |",
    f"| 🟠 Medium Severity Failures | {medium_fails} |",
    f"| 🟡 Low Severity Failures | {low_fails} |",
    "",
    "---",
    "",
    "## Detailed Findings",
    "",
]

# Group findings by control family
findings_by_family: dict = {}
for f in findings:
    findings_by_family.setdefault(f["family"], []).append(f)

for family, items in findings_by_family.items():
    family_pass = sum(1 for i in items if i["status"] == "PASS")
    family_fail = sum(1 for i in items if i["status"] == "FAIL")
    lines += [
        f"### {family}",
        "",
        f"*{family_pass} passed / {family_fail} failed*",
        "",
    ]
    for f in items:
        icon = SEVERITY_ICON.get(f["severity"], "")
        status_badge = "✅ PASS" if f["status"] == "PASS" else "❌ FAIL"
        lines += [
            f"#### {icon} [{f['cis_id']}] {f['name']}",
            "",
            f"| Field | Value |",
            f"|-------|-------|",
            f"| **Check ID** | {f['cis_id']} |",
            f"| **Control Family** | {f['family']} |",
            f"| **Severity** | {icon} {f['severity']} |",
            f"| **Result** | {status_badge} |",
            f"| **Observed Value** | {f['observed']} |",
            f"| **Expected Value** | {f['expected']} |",
            "",
        ]
        if f["status"] == "FAIL":
            lines += [
                "> **Remediation Steps**",
                ">",
                f"> {f['remediation']}",
                "",
            ]
    lines += ["---", ""]

report_path = os.path.expanduser("~/Downloads/panos_report.md")
with open(report_path, "w") as fh:
    fh.write("\n".join(lines) + "\n")

print(f"Report written to {report_path}  ({passed_count} passed, {failed_count} failed out of {total_count} checks)")
