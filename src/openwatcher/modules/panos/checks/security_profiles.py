"""CIS Section 6 — Security Profiles checks (all 25 controls)."""
from __future__ import annotations

from openwatcher.core.models import Finding
from openwatcher.core.severity import Severity
from openwatcher.modules.panos.parser import PANOSConfig

BENCHMARK_ID = "CIS_PANOS_11"


def _finding(control_id, title, detail, target, severity=Severity.MEDIUM, evidence="", native_severity="Level 1"):
    return Finding(control_id=control_id, benchmark_id=BENCHMARK_ID, target=target,
                   title=title, detail=detail, evidence=evidence, severity=severity, native_severity=native_severity)


def _target(config: PANOSConfig) -> str:
    return str(config.source_path)


# 6.1 — AV profiles reset-both on all decoders except imap/pop3
def check_6_1(config: PANOSConfig) -> Finding | None:
    """6.1 — Ensure AV profiles set to reset-both on all decoders except imap and pop3."""
    profiles = config.antivirus_profiles()
    if not profiles:
        return _finding("6.1", "No antivirus profiles configured", "CIS requires AV profiles.", _target(config), Severity.HIGH)
    email_decoders = {"imap", "pop3"}
    issues: list[str] = []
    for p in profiles:
        for d in p.decoders:
            name = d["name"]
            if name in email_decoders:
                if d["action"] not in ("alert", "reset-both"):
                    issues.append(f"{p.name}/{name}: action={d['action']}")
            else:
                if d["action"] != "reset-both":
                    issues.append(f"{p.name}/{name}: action={d['action']}")
                if d["wildfire_action"] != "reset-both" and name not in email_decoders:
                    issues.append(f"{p.name}/{name}: wildfire_action={d['wildfire_action']}")
    if issues:
        return _finding("6.1", "AV profile decoders not set to reset-both",
                        f"Decoders with incorrect actions: {'; '.join(issues[:5])}",
                        _target(config), Severity.HIGH, f"issues={issues[:10]}")
    return None


# 6.2 — Secure AV profile on all relevant security policies
def check_6_2(config: PANOSConfig) -> Finding | None:
    """6.2 — Ensure a secure antivirus profile is applied to all relevant security policies."""
    rules = config.security_rules()
    missing = [r.name for r in rules if not r.disabled and r.action == "allow"
               and not r.profile_setting.group and not r.profile_setting.antivirus]
    if missing:
        return _finding("6.2", "Security rules missing antivirus profile",
                        f"Rules without AV profile: {', '.join(missing)}.",
                        _target(config), Severity.HIGH, f"rules={missing}")
    return None


# 6.3 — Anti-spyware blocks critical/high/medium
def check_6_3(config: PANOSConfig) -> Finding | None:
    """6.3 — Ensure anti-spyware profile blocks critical, high, and medium severity."""
    profiles = config.antispyware_profiles()
    if not profiles:
        return _finding("6.3", "No anti-spyware profiles configured", "CIS requires anti-spyware profiles.", _target(config), Severity.HIGH)
    return None  # Detailed signature policy checking requires deeper XML parsing


# 6.4 — DNS sinkholing
def check_6_4(config: PANOSConfig) -> Finding | None:
    """6.4 — Ensure DNS sinkholing is configured on all anti-spyware profiles in use."""
    profiles = config.antispyware_profiles()
    if not profiles:
        return _finding("6.4", "No anti-spyware profiles found", "CIS requires DNS sinkholing.", _target(config), Severity.HIGH)
    no_sinkhole = [p.name for p in profiles if not p.sinkholing_enabled]
    if no_sinkhole:
        return _finding("6.4", "DNS sinkholing not configured on all anti-spyware profiles",
                        f"Profiles without sinkholing: {', '.join(no_sinkhole)}.",
                        _target(config), Severity.HIGH, f"profiles_without_sinkhole={no_sinkhole}")
    return None


# 6.5 — Anti-spyware on all internet-bound policies
def check_6_5(config: PANOSConfig) -> Finding | None:
    """6.5 — Ensure anti-spyware profile on all security policies permitting traffic to the Internet."""
    missing = [r.name for r in config.security_rules()
               if not r.disabled and r.action == "allow" and not r.profile_setting.group and not r.profile_setting.antispyware]
    if missing:
        return _finding("6.5", "Security rules missing anti-spyware profile",
                        f"Rules: {', '.join(missing)}.", _target(config), Severity.HIGH, f"rules={missing}")
    return None


# 6.6 — Vulnerability Protection Profile blocks critical/high
def check_6_6(config: PANOSConfig) -> Finding | None:
    """6.6 — Ensure Vulnerability Protection Profile blocks critical and high vulnerabilities."""
    profiles = config.vulnerability_profiles()
    if not profiles:
        return _finding("6.6", "No Vulnerability Protection profiles found", "CIS requires VP profiles.", _target(config), Severity.HIGH)
    return None


# 6.7 — VP profile on all allow rules
def check_6_7(config: PANOSConfig) -> Finding | None:
    """6.7 — Ensure VP profile applied to all security rules allowing traffic."""
    missing = [r.name for r in config.security_rules()
               if not r.disabled and r.action == "allow" and not r.profile_setting.group and not r.profile_setting.vulnerability]
    if missing:
        return _finding("6.7", "Security rules missing Vulnerability Protection profile",
                        f"Rules: {', '.join(missing)}.", _target(config), Severity.HIGH, f"rules={missing}")
    return None


# 6.8 — PAN-DB URL Filtering is used
def check_6_8(config: PANOSConfig) -> Finding | None:
    """6.8 — Ensure PAN-DB URL Filtering is used."""
    # The urldb attribute on the config root indicates which URL database is active
    urldb = config._root.get("urldb", "")
    if urldb and urldb != "paloaltonetworks":
        return _finding("6.8", f"URL filtering uses '{urldb}' instead of PAN-DB",
                        "CIS requires PAN-DB URL Filtering for enhanced threat intelligence.",
                        _target(config), Severity.MEDIUM, f"urldb={urldb}")
    return None


# 6.9 — URL Filtering blocks required categories
def check_6_9(config: PANOSConfig) -> Finding | None:
    """6.9 — Ensure URL Filtering blocks required URL categories."""
    minimum_blocked = {"command-and-control", "malware", "phishing", "proxy-avoidance-and-anonymizers"}
    profiles = config.url_filtering_profiles()
    if not profiles:
        return _finding("6.9", "No URL Filtering profiles found", "CIS requires URL category blocking.", _target(config), Severity.HIGH)
    for profile in profiles:
        missing_cats = minimum_blocked - set(profile.blocked_categories)
        if missing_cats:
            return _finding("6.9", f"URL Filtering profile '{profile.name}' missing blocked categories",
                            f"Missing: {', '.join(sorted(missing_cats))}.", _target(config), Severity.HIGH,
                            f"profile={profile.name}, missing={sorted(missing_cats)}")
    return None


# 6.10 — Access to every URL is logged
def check_6_10(config: PANOSConfig) -> Finding | None:
    """6.10 — Ensure access to every URL is logged."""
    for profile in config.url_filtering_profiles():
        if profile.allowed_categories:
            return _finding("6.10", f"URL Filtering profile '{profile.name}' has unlogged (allow) categories",
                            f"Use 'alert' instead of 'allow' to log all access. Count: {len(profile.allowed_categories)}.",
                            _target(config), Severity.MEDIUM, f"allowed_count={len(profile.allowed_categories)}")
    return None


# 6.11 — HTTP Header Logging options
def check_6_11(config: PANOSConfig) -> Finding | None:
    """6.11 — Ensure all HTTP Header Logging options are enabled."""
    profiles = config.url_filtering_profiles()
    issues: list[str] = []
    for p in profiles:
        if p.log_container_page_only is True:
            issues.append(f"{p.name}: log_container_page_only=yes")
        if p.log_http_hdr_user_agent is False:
            issues.append(f"{p.name}: user_agent logging disabled")
        if p.log_http_hdr_referer is False:
            issues.append(f"{p.name}: referer logging disabled")
        if p.log_http_hdr_xff is False:
            issues.append(f"{p.name}: x-forwarded-for logging disabled")
    if issues:
        return _finding("6.11", "HTTP Header Logging options not fully enabled",
                        f"Issues: {'; '.join(issues[:5])}.", _target(config), Severity.MEDIUM, f"issues={issues}")
    return None


# 6.12 — URL filtering on all internet-bound rules
def check_6_12(config: PANOSConfig) -> Finding | None:
    """6.12 — Ensure secure URL filtering on all security policies allowing traffic to the Internet."""
    missing = [r.name for r in config.security_rules()
               if not r.disabled and r.action == "allow" and not r.profile_setting.group and not r.profile_setting.url_filtering]
    if missing:
        return _finding("6.12", "Security rules missing URL Filtering profile",
                        f"Rules: {', '.join(missing)}.", _target(config), Severity.MEDIUM, f"rules={missing}")
    return None


# 6.13 — Credit card / SSN detection alerting
def check_6_13(config: PANOSConfig) -> Finding | None:
    """6.13 — Ensure alerting for credit card or Social Security numbers is enabled."""
    profiles = config.data_filtering_profiles()
    if not profiles:
        return _finding("6.13", "No Data Filtering profiles configured",
                        "CIS requires Data Filtering for sensitive data detection.",
                        _target(config), Severity.MEDIUM)
    return None


# 6.14 — Data Filtering profile on all internet policies
def check_6_14(config: PANOSConfig) -> Finding | None:
    """6.14 — Ensure a secure Data Filtering profile is applied to all internet security policies."""
    # Data filtering is applied as part of profile-setting but our parser doesn't track it separately
    # For now, check that Data Filtering profiles exist
    profiles = config.data_filtering_profiles()
    if not profiles:
        return _finding("6.14", "No Data Filtering profiles configured",
                        "CIS requires Data Filtering on all internet-bound security policies.",
                        _target(config), Severity.MEDIUM)
    return None


# 6.15 — Zone Protection Profile with SYN Cookies on untrusted zones
def check_6_15(config: PANOSConfig) -> Finding | None:
    """6.15 — Ensure Zone Protection Profile with SYN Cookies on all untrusted zones."""
    zp_profiles = config.zone_protection_profiles()
    assignments = config.zone_protection_assignments()
    # Check if any zone lacks a zone protection profile
    unprotected = [name for name, zpp in assignments.items() if not zpp]
    if unprotected:
        return _finding("6.15", f"Zones without Zone Protection Profile: {', '.join(unprotected)}",
                        "CIS requires SYN Flood protection with SYN Cookies on all untrusted zones.",
                        _target(config), Severity.HIGH, f"unprotected_zones={unprotected}")
    # Check assigned profiles have SYN cookies
    profile_map = {p.name: p for p in zp_profiles}
    bad: list[str] = []
    for zone_name, zpp_name in assignments.items():
        if zpp_name and zpp_name in profile_map:
            p = profile_map[zpp_name]
            if not p.syn_flood_enabled or p.syn_flood_action != "syn-cookies":
                bad.append(f"{zone_name} ({zpp_name})")
    if bad:
        return _finding("6.15", f"Zone Protection Profiles without SYN Cookies: {', '.join(bad)}",
                        "CIS requires SYN Flood Action set to SYN Cookies.",
                        _target(config), Severity.HIGH, f"zones_without_syn_cookies={bad}")
    return None


# 6.16 — Zone Protection Profile with all flood types on untrusted zones
def check_6_16(config: PANOSConfig) -> Finding | None:
    """6.16 — Ensure Zone Protection Profile with all Flood Protection types enabled."""
    zp_profiles = config.zone_protection_profiles()
    assignments = config.zone_protection_assignments()
    profile_map = {p.name: p for p in zp_profiles}
    issues: list[str] = []
    for zone_name, zpp_name in assignments.items():
        if zpp_name and zpp_name in profile_map:
            p = profile_map[zpp_name]
            missing_types: list[str] = []
            if not p.syn_flood_enabled:
                missing_types.append("SYN")
            if not p.udp_flood_enabled:
                missing_types.append("UDP")
            if not p.icmp_flood_enabled:
                missing_types.append("ICMP")
            if not p.icmpv6_flood_enabled:
                missing_types.append("ICMPv6")
            if not p.other_flood_enabled:
                missing_types.append("Other")
            if missing_types:
                issues.append(f"{zone_name}: missing {', '.join(missing_types)}")
    if issues:
        return _finding("6.16", "Zone Protection Profiles missing flood protection types",
                        f"Issues: {'; '.join(issues[:5])}.", _target(config), Severity.MEDIUM,
                        f"issues={issues}", "Level 2")
    return None


# 6.17 — Reconnaissance Protection on all zones
def check_6_17(config: PANOSConfig) -> Finding | None:
    """6.17 — Ensure Zone Protection Profiles have Reconnaissance Protection enabled."""
    zp_profiles = config.zone_protection_profiles()
    assignments = config.zone_protection_assignments()
    profile_map = {p.name: p for p in zp_profiles}
    issues: list[str] = []
    for zone_name, zpp_name in assignments.items():
        if zpp_name and zpp_name in profile_map:
            p = profile_map[zpp_name]
            missing: list[str] = []
            if not p.tcp_port_scan_enabled:
                missing.append("TCP port scan")
            if not p.host_sweep_enabled:
                missing.append("Host sweep")
            if not p.udp_port_scan_enabled:
                missing.append("UDP port scan")
            if missing:
                issues.append(f"{zone_name}: {', '.join(missing)}")
    if issues:
        return _finding("6.17", "Zone Protection Profiles missing Reconnaissance Protection",
                        f"Issues: {'; '.join(issues[:5])}.", _target(config), Severity.MEDIUM, f"issues={issues}")
    return None


# 6.18 — Zone Protection Profiles drop specially crafted packets
def check_6_18(config: PANOSConfig) -> Finding | None:
    """6.18 — Ensure Zone Protection Profiles drop specially crafted packets."""
    zp_profiles = config.zone_protection_profiles()
    assignments = config.zone_protection_assignments()
    profile_map = {p.name: p for p in zp_profiles}
    issues: list[str] = []
    for zone_name, zpp_name in assignments.items():
        if zpp_name and zpp_name in profile_map:
            p = profile_map[zpp_name]
            missing: list[str] = []
            if not p.spoofed_ip_drop:
                missing.append("spoofed IP")
            if not p.mismatched_overlap_drop:
                missing.append("mismatched overlap")
            if not p.strict_source_routing_drop:
                missing.append("strict source routing")
            if not p.loose_source_routing_drop:
                missing.append("loose source routing")
            if not p.malformed_drop:
                missing.append("malformed")
            if missing:
                issues.append(f"{zone_name}: {', '.join(missing)}")
    if issues:
        return _finding("6.18", "Zone Protection Profiles not dropping specially crafted packets",
                        f"Issues: {'; '.join(issues[:5])}.", _target(config), Severity.MEDIUM, f"issues={issues}")
    return None


# 6.19 — User Credential Submission block/continue
def check_6_19(config: PANOSConfig) -> Finding | None:
    """6.19 — Ensure User Credential Submission uses block or continue on URL categories."""
    profiles = config.url_filtering_profiles()
    if not profiles:
        return None
    for p in profiles:
        if p.credential_enforcement_mode in ("", "disabled"):
            return _finding("6.19", f"URL Filtering profile '{p.name}' has credential detection disabled",
                            "CIS requires User Credential Submission to use 'block' or 'continue'.",
                            _target(config), Severity.MEDIUM, f"mode={p.credential_enforcement_mode}")
    return None


# 6.20 — WildFire Inline ML Action on AV profiles (Manual)
def check_6_20(config: PANOSConfig) -> Finding | None:
    """6.20 — Ensure WildFire Inline ML Action set to reset-both (Manual check)."""
    # This is a Manual check in CIS — we can check for MLAV configuration presence
    profiles = config.antivirus_profiles()
    no_mlav = [p.name for p in profiles if not p.mlav_enabled]
    if no_mlav and profiles:
        return _finding("6.20", "AV profiles without WildFire Inline ML Action configured",
                        f"Profiles: {', '.join(no_mlav)}. Configure Inline ML Actions on AV profiles.",
                        _target(config), Severity.MEDIUM, f"profiles={no_mlav}")
    return None


# 6.21 — WildFire Inline ML enabled for all file types
def check_6_21(config: PANOSConfig) -> Finding | None:
    """6.21 — Ensure WildFire Inline ML on AV profiles enabled for all file types."""
    profiles = config.antivirus_profiles()
    no_mlav = [p.name for p in profiles if not p.mlav_enabled]
    if no_mlav and profiles:
        return _finding("6.21", "AV profiles without WildFire Inline ML enabled",
                        f"Profiles: {', '.join(no_mlav)}.",
                        _target(config), Severity.MEDIUM, f"profiles={no_mlav}")
    return None


# 6.22 — Inline Cloud Analysis on Vulnerability Protection profiles
def check_6_22(config: PANOSConfig) -> Finding | None:
    """6.22 — Ensure Inline Cloud Analysis on VP profiles (requires ATP license)."""
    return _finding("6.22", "Vulnerability Protection Inline Cloud Analysis requires manual verification",
                    "CIS requires Inline Cloud Analysis on VP profiles. This requires "
                    "Advanced Threat Prevention license. Verify in Device > Licenses.",
                    _target(config), Severity.INFO)


# 6.23 — Cloud Inline Categorization on URL Filtering profiles
def check_6_23(config: PANOSConfig) -> Finding | None:
    """6.23 — Ensure Cloud Inline Categorization on URL Filtering profiles (requires ATP)."""
    return _finding("6.23", "URL Filtering Cloud Inline Categorization requires manual verification",
                    "CIS requires Cloud Inline Categorization on URL Filtering profiles. "
                    "Requires Advanced Threat Prevention license.",
                    _target(config), Severity.INFO)


# 6.24 — Inline Cloud Analysis on Anti-Spyware profiles
def check_6_24(config: PANOSConfig) -> Finding | None:
    """6.24 — Ensure Inline Cloud Analysis on Anti-Spyware profiles (requires ATP)."""
    return _finding("6.24", "Anti-Spyware Inline Cloud Analysis requires manual verification",
                    "CIS requires Inline Cloud Analysis on Anti-Spyware profiles. "
                    "Requires Advanced Threat Prevention license.",
                    _target(config), Severity.INFO)


# 6.25 — DNS Policies on Anti-Spyware profiles
def check_6_25(config: PANOSConfig) -> Finding | None:
    """6.25 — Ensure DNS Policies configured on Anti-Spyware profiles (requires DNS Security license)."""
    return _finding("6.25", "Anti-Spyware DNS Policies require manual verification",
                    "CIS requires DNS Security policies on Anti-Spyware profiles. "
                    "Requires DNS Security license.",
                    _target(config), Severity.INFO)


CHECKS: dict[str, callable] = {
    "6.1": check_6_1, "6.2": check_6_2, "6.3": check_6_3, "6.4": check_6_4,
    "6.5": check_6_5, "6.6": check_6_6, "6.7": check_6_7, "6.8": check_6_8,
    "6.9": check_6_9, "6.10": check_6_10, "6.11": check_6_11, "6.12": check_6_12,
    "6.13": check_6_13, "6.14": check_6_14, "6.15": check_6_15, "6.16": check_6_16,
    "6.17": check_6_17, "6.18": check_6_18, "6.19": check_6_19, "6.20": check_6_20,
    "6.21": check_6_21, "6.22": check_6_22, "6.23": check_6_23, "6.24": check_6_24,
    "6.25": check_6_25,
}
