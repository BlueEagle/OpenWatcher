"""CIS Section 2 — User Identification checks."""
from __future__ import annotations

from openwatcher.core.models import Finding
from openwatcher.core.severity import Severity
from openwatcher.modules.panos.parser import PANOSConfig

BENCHMARK_ID = "CIS_PANOS_11"


def _finding(control_id, title, detail, target, severity=Severity.MEDIUM, evidence="", native_severity="Level 1"):
    return Finding(control_id=control_id, benchmark_id=BENCHMARK_ID, target=target,
                   title=title, detail=detail, evidence=evidence, severity=severity, native_severity=native_severity)


def check_2_1(config: PANOSConfig) -> Finding | None:
    """2.1 — Ensure IP addresses are mapped to usernames."""
    # Check if any zone has User-ID enabled
    for vsys_name in ["vsys1"]:
        vsys_el = config._vsys_entry(vsys_name)
        if vsys_el is None:
            continue
        for zone in vsys_el.findall("./zone/entry"):
            uid = zone.find("./network/enable-user-identification")
            if uid is not None and uid.text and uid.text.strip() == "yes":
                return None  # At least one zone has User-ID
    return _finding("2.1", "User-ID is not enabled on any zone",
                    "CIS L2 requires IP-to-username mapping for user-based policy and forensics.",
                    str(config.source_path), Severity.MEDIUM, native_severity="Level 2")


def check_2_2(config: PANOSConfig) -> Finding | None:
    """2.2 — Ensure WMI probing is disabled."""
    uid = config.userid_config()
    if uid.wmi_probing_enabled is True:
        return _finding("2.2", "WMI probing is enabled",
                        "WMI probing exposes domain admin credentials to capture. Use User-ID Agents instead.",
                        str(config.source_path), Severity.HIGH, "wmi_probing_enabled=True", "Level 2")
    return None


def check_2_3(config: PANOSConfig) -> Finding | None:
    """2.3 — Ensure User-ID is only enabled for internal trusted interfaces."""
    profiles = config.interface_management_profiles()
    uid_on_profiles = [p.name for p in profiles if p.userid_enabled]
    if uid_on_profiles:
        return _finding("2.3", "User-ID enabled on interface management profiles",
                        f"User-ID should only be enabled on trusted internal interfaces. "
                        f"Profiles with User-ID: {', '.join(uid_on_profiles)}. Verify these are internal only.",
                        str(config.source_path), Severity.MEDIUM, f"userid_profiles={uid_on_profiles}")
    return None


def check_2_4(config: PANOSConfig) -> Finding | None:
    """2.4 — Ensure Include/Exclude Networks is used if User-ID is enabled."""
    uid = config.userid_config()
    # Only relevant if User-ID is in use — check for WMI or agent config
    wmi_el = config._device.find("./deviceconfig/setting/user-id-agent")
    if wmi_el is None:
        return None  # User-ID agent not configured
    if not uid.include_exclude_networks:
        return _finding("2.4", "User-ID Include/Exclude Networks not configured",
                        "CIS requires Include/Exclude Networks to limit User-ID scope to trusted networks only.",
                        str(config.source_path), Severity.MEDIUM)
    return None


def check_2_5(config: PANOSConfig) -> Finding | None:
    """2.5 — Ensure User-ID Agent has minimal permissions (Manual — cannot assess from config)."""
    return _finding("2.5", "User-ID Agent permissions require manual verification",
                    "CIS requires the User-ID service account to be a member of only Event Log Readers, "
                    "Distributed COM Users, and Domain Users. This must be verified in Active Directory.",
                    str(config.source_path), Severity.INFO, native_severity="Level 1")


def check_2_6(config: PANOSConfig) -> Finding | None:
    """2.6 — Ensure User-ID service account has no interactive logon (Manual — cannot assess from config)."""
    return _finding("2.6", "User-ID service account interactive logon requires manual verification",
                    "CIS requires the User-ID service account to be restricted from interactive logon. "
                    "Verify via Active Directory Group Policy or Managed Service Accounts.",
                    str(config.source_path), Severity.INFO, native_severity="Level 1")


def check_2_7(config: PANOSConfig) -> Finding | None:
    """2.7 — Ensure remote access for User-ID service account is forbidden (Manual — cannot assess from config)."""
    return _finding("2.7", "User-ID service account remote access requires manual verification",
                    "CIS requires the User-ID service account to have no VPN, RDP, or remote access capability. "
                    "Verify in Active Directory and VPN/remote access systems.",
                    str(config.source_path), Severity.INFO, native_severity="Level 1")


def check_2_8(config: PANOSConfig) -> Finding | None:
    """2.8 — Ensure security policies restrict User-ID Agent traffic from crossing into untrusted zones."""
    rules = config.security_rules()
    # Look for a deny rule blocking msrpc from the UID agent to untrusted zones
    has_deny = False
    for rule in rules:
        if rule.action in ("deny", "drop", "reset-both", "reset-client", "reset-server"):
            if "msrpc" in rule.applications or rule.applications == ["any"]:
                has_deny = True
                break
    if not has_deny:
        return _finding("2.8", "No security policy blocking User-ID Agent traffic to untrusted zones",
                        "CIS requires a deny rule for msrpc from the UID Agent interface to all untrusted zones.",
                        str(config.source_path), Severity.MEDIUM)
    return None


CHECKS: dict[str, callable] = {
    "2.1": check_2_1,
    "2.2": check_2_2,
    "2.3": check_2_3,
    "2.4": check_2_4,
    "2.5": check_2_5,
    "2.6": check_2_6,
    "2.7": check_2_7,
    "2.8": check_2_8,
}
