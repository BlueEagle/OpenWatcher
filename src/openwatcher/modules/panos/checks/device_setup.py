"""CIS Section 1 — Device Setup checks.

Covers: General Settings (1.1), Management Interface (1.2),
Password Requirements (1.3), Authentication Settings (1.4),
SNMP Polling (1.5), Device Services (1.6).
"""
from __future__ import annotations

from openwatcher.core.models import Finding
from openwatcher.core.severity import Severity
from openwatcher.modules.panos.parser import PANOSConfig

BENCHMARK_ID = "CIS_PANOS_11"


def _finding(
    control_id: str,
    title: str,
    detail: str,
    target: str,
    severity: Severity = Severity.MEDIUM,
    evidence: str = "",
    native_severity: str = "Level 1",
) -> Finding:
    return Finding(
        control_id=control_id,
        benchmark_id=BENCHMARK_ID,
        target=target,
        title=title,
        detail=detail,
        evidence=evidence,
        severity=severity,
        native_severity=native_severity,
    )


# -----------------------------------------------------------------------
# 1.1 General Settings
# -----------------------------------------------------------------------


def check_1_1_1_1(config: PANOSConfig) -> Finding | None:
    """1.1.1.1 — Syslog logging should be configured."""
    servers = config.syslog_servers()
    if not servers:
        return _finding(
            "1.1.1.1",
            "Syslog logging is not configured",
            "No syslog server profiles were found. CIS requires syslog "
            "logging to be configured for remote log storage and SIEM integration.",
            target=str(config.source_path),
            severity=Severity.HIGH,
            evidence="syslog_servers: []",
        )
    return None


def check_1_1_2(config: PANOSConfig) -> Finding | None:
    """1.1.2 — Ensure 'Login Banner' is set."""
    banner = config.login_banner
    if not banner:
        return _finding(
            "1.1.2",
            "Login banner is not configured",
            "No login banner is set. CIS requires a legal warning banner "
            "that prohibits unauthorized access and provides notice of monitoring.",
            target=str(config.source_path),
            severity=Severity.LOW,
            evidence="login_banner: ''",
        )
    return None


def check_1_1_3(config: PANOSConfig) -> Finding | None:
    """1.1.3 — Ensure 'Enable Log on High DP Load' is enabled."""
    # Stored under deviceconfig/setting/management/dp-logging/high-dp-load
    # or deviceconfig/setting/management/enable-log-high-dp-load depending on version
    text = config._get_text("./deviceconfig/setting/management/enable-log-high-dp-load")
    if not text:
        text = config._get_text("./deviceconfig/setting/logging-and-reporting/log-on-high-dp-load")
    if text != "yes":
        return _finding(
            "1.1.3",
            "'Enable Log on High DP Load' is not enabled",
            "When packet processing reaches 100% utilization, a system log entry "
            "should be created. This setting is not enabled.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"enable-log-high-dp-load: {text!r}",
        )
    return None


# -----------------------------------------------------------------------
# 1.2 Management Interface Settings
# -----------------------------------------------------------------------


def check_1_2_3(config: PANOSConfig) -> Finding | None:
    """1.2.3 — Ensure HTTP and Telnet are disabled for the management interface."""
    svc = config.management_services()
    issues: list[str] = []
    if svc.http_disabled is not True:
        issues.append("HTTP is enabled (or not explicitly disabled)")
    if svc.telnet_disabled is not True:
        issues.append("Telnet is enabled (or not explicitly disabled)")
    if issues:
        return _finding(
            "1.2.3",
            "HTTP and/or Telnet enabled on management interface",
            "Cleartext management protocols expose credentials to interception. "
            + "; ".join(issues),
            target=str(config.source_path),
            severity=Severity.HIGH,
            evidence=f"http_disabled={svc.http_disabled}, telnet_disabled={svc.telnet_disabled}",
        )
    return None


# -----------------------------------------------------------------------
# 1.3 Minimum Password Requirements
# -----------------------------------------------------------------------


def check_1_3_1(config: PANOSConfig) -> Finding | None:
    """1.3.1 — Ensure 'Minimum Password Complexity' is enabled."""
    pc = config.password_complexity()
    if pc.enabled is not True:
        return _finding(
            "1.3.1",
            "Minimum password complexity is not enabled",
            "Password complexity enforcement is disabled, allowing weak passwords.",
            target=str(config.source_path),
            severity=Severity.HIGH,
            evidence=f"password_complexity.enabled={pc.enabled}",
        )
    return None


def check_1_3_2(config: PANOSConfig) -> Finding | None:
    """1.3.2 — Ensure 'Minimum Length' >= 12."""
    pc = config.password_complexity()
    if pc.minimum_length is None or pc.minimum_length < 12:
        return _finding(
            "1.3.2",
            "Minimum password length is less than 12",
            f"CIS requires minimum password length >= 12. "
            f"Current setting: {pc.minimum_length}.",
            target=str(config.source_path),
            severity=Severity.HIGH,
            evidence=f"minimum_length={pc.minimum_length}",
        )
    return None


def check_1_3_3(config: PANOSConfig) -> Finding | None:
    """1.3.3 — Ensure 'Minimum Uppercase Letters' >= 1."""
    pc = config.password_complexity()
    if pc.minimum_uppercase is None or pc.minimum_uppercase < 1:
        return _finding(
            "1.3.3",
            "Minimum uppercase letters is less than 1",
            f"CIS requires at least 1 uppercase letter. "
            f"Current setting: {pc.minimum_uppercase}.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"minimum_uppercase={pc.minimum_uppercase}",
        )
    return None


def check_1_3_4(config: PANOSConfig) -> Finding | None:
    """1.3.4 — Ensure 'Minimum Lowercase Letters' >= 1."""
    pc = config.password_complexity()
    if pc.minimum_lowercase is None or pc.minimum_lowercase < 1:
        return _finding(
            "1.3.4",
            "Minimum lowercase letters is less than 1",
            f"CIS requires at least 1 lowercase letter. "
            f"Current setting: {pc.minimum_lowercase}.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"minimum_lowercase={pc.minimum_lowercase}",
        )
    return None


def check_1_3_5(config: PANOSConfig) -> Finding | None:
    """1.3.5 — Ensure 'Minimum Numeric Letters' >= 1."""
    pc = config.password_complexity()
    if pc.minimum_numeric is None or pc.minimum_numeric < 1:
        return _finding(
            "1.3.5",
            "Minimum numeric letters is less than 1",
            f"CIS requires at least 1 numeric character. "
            f"Current setting: {pc.minimum_numeric}.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"minimum_numeric={pc.minimum_numeric}",
        )
    return None


def check_1_3_6(config: PANOSConfig) -> Finding | None:
    """1.3.6 — Ensure 'Minimum Special Characters' >= 1."""
    pc = config.password_complexity()
    if pc.minimum_special is None or pc.minimum_special < 1:
        return _finding(
            "1.3.6",
            "Minimum special characters is less than 1",
            f"CIS requires at least 1 special character. "
            f"Current setting: {pc.minimum_special}.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"minimum_special={pc.minimum_special}",
        )
    return None


def check_1_3_7(config: PANOSConfig) -> Finding | None:
    """1.3.7 — Ensure 'Required Password Change Period' <= 90 days."""
    # password-change-period is under mgt-config/password-complexity
    el = config._root.find("./mgt-config/password-complexity/password-change/expiration-period")
    val = None
    if el is not None and el.text:
        try:
            val = int(el.text.strip())
        except ValueError:
            pass
    if val is None or val > 90 or val == 0:
        return _finding(
            "1.3.7",
            "Password change period exceeds 90 days or is not set",
            f"CIS requires password change period <= 90 days. "
            f"Current setting: {val}.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"expiration_period={val}",
        )
    return None


def check_1_3_8(config: PANOSConfig) -> Finding | None:
    """1.3.8 — Ensure 'New Password Differs By Characters' >= 3."""
    el = config._root.find("./mgt-config/password-complexity/new-password-differs-by-characters")
    val = None
    if el is not None and el.text:
        try:
            val = int(el.text.strip())
        except ValueError:
            pass
    if val is None or val < 3:
        return _finding(
            "1.3.8",
            "New password differs by characters is less than 3",
            f"CIS requires new passwords differ by >= 3 characters. "
            f"Current setting: {val}.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"new_password_differs_by={val}",
        )
    return None


def check_1_3_9(config: PANOSConfig) -> Finding | None:
    """1.3.9 — Ensure 'Prevent Password Reuse Limit' >= 24."""
    pc = config.password_complexity()
    if pc.password_history_count is None or pc.password_history_count < 24:
        return _finding(
            "1.3.9",
            "Password reuse limit is less than 24",
            f"CIS requires password history count >= 24. "
            f"Current setting: {pc.password_history_count}.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"password_history_count={pc.password_history_count}",
        )
    return None


def check_1_3_10(config: PANOSConfig) -> Finding | None:
    """1.3.10 — Ensure 'Password Profiles' do not exist."""
    profiles = config._root.findall("./mgt-config/password-profile/entry")
    if profiles:
        names = [p.get("name", "") for p in profiles]
        return _finding(
            "1.3.10",
            "Password profiles exist that may weaken password policy",
            f"Password profiles override global complexity settings. "
            f"Found profiles: {', '.join(names)}. CIS recommends these do not exist.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"password_profiles={names}",
        )
    return None


# -----------------------------------------------------------------------
# 1.4 Authentication Settings (for Device Mgmt)
# -----------------------------------------------------------------------


def check_1_4_1(config: PANOSConfig) -> Finding | None:
    """1.4.1 — Ensure 'Idle timeout' <= 10 minutes."""
    timeout = config.idle_timeout
    if timeout is None or timeout > 10:
        return _finding(
            "1.4.1",
            "Admin idle timeout exceeds 10 minutes or is not set",
            f"CIS requires idle timeout <= 10 minutes. "
            f"Current setting: {timeout}.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"idle_timeout={timeout}",
        )
    return None


def check_1_4_2(config: PANOSConfig) -> Finding | None:
    """1.4.2 — Ensure 'Failed Attempts' and 'Lockout Time' are configured."""
    lockout = config.admin_lockout()
    issues: list[str] = []
    if lockout.failed_attempts is None or lockout.failed_attempts == 0:
        issues.append(f"failed_attempts={lockout.failed_attempts}")
    if lockout.lockout_time is None or lockout.lockout_time == 0:
        issues.append(f"lockout_time={lockout.lockout_time}")
    if issues:
        return _finding(
            "1.4.2",
            "Admin lockout policy is not properly configured",
            "Both Failed Attempts and Lockout Time must be set to non-zero values "
            "in an Authentication Profile. " + "; ".join(issues),
            target=str(config.source_path),
            severity=Severity.HIGH,
            evidence=", ".join(issues),
        )
    return None


# -----------------------------------------------------------------------
# 1.5 SNMP Polling Settings
# -----------------------------------------------------------------------


def check_1_5_1(config: PANOSConfig) -> Finding | None:
    """1.5.1 — Ensure 'V3' is selected for SNMP polling."""
    snmp_version = config._get_text("./deviceconfig/system/snmp-setting/access-setting/version/v3")
    # If the v3 element exists, SNMP V3 is configured
    v3_el = config._device.find("./deviceconfig/system/snmp-setting/access-setting/version/v3")
    if v3_el is None:
        # Check if SNMP is configured at all
        snmp_el = config._device.find("./deviceconfig/system/snmp-setting")
        if snmp_el is not None:
            return _finding(
                "1.5.1",
                "SNMP polling is not set to V3",
                "SNMP is configured but not using V3. SNMPv2c does not support "
                "encryption and exposes community strings.",
                target=str(config.source_path),
                severity=Severity.MEDIUM,
                evidence="snmp_version=not_v3",
            )
    return None


# -----------------------------------------------------------------------
# 1.6 Device Services Settings
# -----------------------------------------------------------------------


def check_1_6_1(config: PANOSConfig) -> Finding | None:
    """1.6.1 — Ensure 'Verify Update Server Identity' is enabled."""
    val = config._get_text("./deviceconfig/system/update-server/verify-update-server")
    if not val:
        val = config._get_text("./deviceconfig/system/server-verification")
    if val != "yes":
        return _finding(
            "1.6.1",
            "'Verify Update Server Identity' is not enabled",
            "Without update server identity verification, the device is vulnerable to "
            "evilgrade-style attacks from a compromised DNS.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"verify_update_server={val!r}",
        )
    return None


def check_1_6_2(config: PANOSConfig) -> Finding | None:
    """1.6.2 — Ensure redundant NTP servers are configured."""
    ntp = config.ntp_servers()
    issues: list[str] = []
    if not ntp.primary:
        issues.append("primary NTP not configured")
    if not ntp.secondary:
        issues.append("secondary NTP not configured")
    if issues:
        return _finding(
            "1.6.2",
            "Redundant NTP servers are not configured",
            "CIS requires both primary and secondary NTP servers. "
            + "; ".join(issues),
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"primary={ntp.primary!r}, secondary={ntp.secondary!r}",
        )
    return None


# -----------------------------------------------------------------------
# 1.1.1.2 — SNMPv3 traps
# -----------------------------------------------------------------------


def check_1_1_1_2(config: PANOSConfig) -> Finding | None:
    """1.1.1.2 — SNMPv3 traps should be configured."""
    profiles = config.snmp_trap_profiles()
    if not profiles:
        return _finding(
            "1.1.1.2",
            "No SNMP trap profiles configured",
            "CIS L2 requires SNMPv3 traps for encrypted remote logging.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            native_severity="Level 2",
        )
    non_v3 = [p.name for p in profiles if p.version != "v3"]
    if non_v3:
        return _finding(
            "1.1.1.2",
            "SNMP trap profiles not using V3",
            f"SNMP trap profiles not using V3: {', '.join(non_v3)}.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"non_v3_profiles={non_v3}",
            native_severity="Level 2",
        )
    return None


# -----------------------------------------------------------------------
# 1.2.1 — Permitted IP Addresses on management interface
# -----------------------------------------------------------------------


def check_1_2_1(config: PANOSConfig) -> Finding | None:
    """1.2.1 — Ensure 'Permitted IP Addresses' is set for device management."""
    ips = config.management_permitted_ips
    if not ips:
        return _finding(
            "1.2.1",
            "No permitted IP addresses set on management interface",
            "Management access is not restricted to specific IPs. "
            "CIS requires limiting management access to administrator IPs only.",
            target=str(config.source_path),
            severity=Severity.HIGH,
        )
    return None


# -----------------------------------------------------------------------
# 1.2.2 — Permitted IPs on all management profiles with SSH/HTTPS/SNMP
# -----------------------------------------------------------------------


def check_1_2_2(config: PANOSConfig) -> Finding | None:
    """1.2.2 — Ensure 'Permitted IP Addresses' is set for management profiles."""
    profiles = config.interface_management_profiles()
    no_ips: list[str] = []
    for p in profiles:
        if (p.ssh_enabled or p.https_enabled or p.snmp_enabled) and not p.permitted_ips:
            no_ips.append(p.name)
    if no_ips:
        return _finding(
            "1.2.2",
            "Management profiles with SSH/HTTPS/SNMP lack permitted IP restrictions",
            f"Profiles without IP restrictions: {', '.join(no_ips)}.",
            target=str(config.source_path),
            severity=Severity.HIGH,
            evidence=f"profiles_without_permitted_ips={no_ips}",
        )
    return None


# -----------------------------------------------------------------------
# 1.2.4 — HTTP/Telnet disabled on all management profiles
# -----------------------------------------------------------------------


def check_1_2_4(config: PANOSConfig) -> Finding | None:
    """1.2.4 — Ensure HTTP and Telnet are disabled for all management profiles."""
    profiles = config.interface_management_profiles()
    insecure: list[str] = []
    for p in profiles:
        if p.http_enabled or p.telnet_enabled:
            insecure.append(p.name)
    if insecure:
        return _finding(
            "1.2.4",
            "Management profiles with HTTP or Telnet enabled",
            f"Cleartext protocols on profiles: {', '.join(insecure)}.",
            target=str(config.source_path),
            severity=Severity.HIGH,
            evidence=f"insecure_profiles={insecure}",
        )
    return None


# -----------------------------------------------------------------------
# 1.2.5 — Valid certificate for browser-based admin interface
# -----------------------------------------------------------------------


def check_1_2_5(config: PANOSConfig) -> Finding | None:
    """1.2.5 — Ensure valid certificate is set for browser-based administrator interface."""
    ssl_profile = config._get_text("./deviceconfig/setting/management/ssl-tls-service-profile")
    if not ssl_profile:
        return _finding(
            "1.2.5",
            "No SSL/TLS service profile set for management interface",
            "Using the default self-signed certificate. CIS L2 requires a trusted certificate.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            native_severity="Level 2",
        )
    return None


# -----------------------------------------------------------------------
# 1.6.3 — Certificate Securing Remote Access VPNs is Valid
# -----------------------------------------------------------------------


def check_1_6_3(config: PANOSConfig) -> Finding | None:
    """1.6.3 — Ensure the Certificate Securing Remote Access VPNs is Valid (Manual — config hint)."""
    # We can check if GlobalProtect portals/gateways have SSL/TLS profiles configured
    gp_portals = config._device.findall("./vsys/entry/global-protect/global-protect-portal/entry")
    gp_gateways = config._device.findall("./vsys/entry/global-protect/global-protect-gateway/entry")
    if not gp_portals and not gp_gateways:
        return None  # No GlobalProtect configured — not applicable
    missing: list[str] = []
    for portal in gp_portals:
        name = portal.get("name", "")
        ssl = portal.find("./ssl-tls-service-profile")
        if ssl is None or not ssl.text:
            missing.append(f"portal:{name}")
    for gw in gp_gateways:
        name = gw.get("name", "")
        ssl = gw.find("./ssl-tls-service-profile")
        if ssl is None or not ssl.text:
            missing.append(f"gateway:{name}")
    if missing:
        return _finding(
            "1.6.3",
            "GlobalProtect components missing SSL/TLS service profile",
            f"Components without SSL/TLS profile: {', '.join(missing)}. "
            "CIS L2 requires valid certificates for VPN.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"missing_ssl_profiles={missing}",
            native_severity="Level 2",
        )
    return None


# -----------------------------------------------------------------------
# 1.7.1 — Post-Quantum (PQ) on IKEv2 VPNs
# -----------------------------------------------------------------------


def check_1_7_1(config: PANOSConfig) -> Finding | None:
    """1.7.1 — Enabling Post-Quantum (PQ) on IKEv2 VPNs (Manual — config hint)."""
    ike_gateways = config._device.findall("./network/ike/gateway/entry")
    if not ike_gateways:
        return None  # No IKE gateways — not applicable
    no_pq: list[str] = []
    for gw in ike_gateways:
        name = gw.get("name", "")
        pq_el = gw.find("./protocol/ikev2/pq-ppk/enable")
        if pq_el is None or not pq_el.text or pq_el.text.strip() != "yes":
            no_pq.append(name)
    if no_pq:
        return _finding(
            "1.7.1",
            "IKEv2 VPN gateways without Post-Quantum PPK",
            f"Gateways without PQ PPK: {', '.join(no_pq)}.",
            target=str(config.source_path),
            severity=Severity.LOW,
            evidence=f"gateways_without_pq={no_pq}",
            native_severity="Level 2",
        )
    return None


# -----------------------------------------------------------------------
# Registry of all Section 1 checks
# -----------------------------------------------------------------------

CHECKS: dict[str, callable] = {
    "1.1.1.1": check_1_1_1_1,
    "1.1.1.2": check_1_1_1_2,
    "1.1.2": check_1_1_2,
    "1.1.3": check_1_1_3,
    "1.2.1": check_1_2_1,
    "1.2.2": check_1_2_2,
    "1.2.3": check_1_2_3,
    "1.2.4": check_1_2_4,
    "1.2.5": check_1_2_5,
    "1.3.1": check_1_3_1,
    "1.3.2": check_1_3_2,
    "1.3.3": check_1_3_3,
    "1.3.4": check_1_3_4,
    "1.3.5": check_1_3_5,
    "1.3.6": check_1_3_6,
    "1.3.7": check_1_3_7,
    "1.3.8": check_1_3_8,
    "1.3.9": check_1_3_9,
    "1.3.10": check_1_3_10,
    "1.4.1": check_1_4_1,
    "1.4.2": check_1_4_2,
    "1.5.1": check_1_5_1,
    "1.6.1": check_1_6_1,
    "1.6.2": check_1_6_2,
    "1.6.3": check_1_6_3,
    "1.7.1": check_1_7_1,
}
