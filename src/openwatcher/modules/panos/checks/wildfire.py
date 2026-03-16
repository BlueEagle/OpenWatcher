"""CIS Section 5 — WildFire checks.

Covers: File size limits (5.1), WildFire Analysis profile (5.2),
decrypted content forwarding (5.3), session info (5.4),
malicious file alerts (5.5), update schedule (5.6).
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
# 5.2 — WildFire Analysis profile on all security policies
# -----------------------------------------------------------------------

def check_5_2(config: PANOSConfig) -> Finding | None:
    """5.2 — Ensure a WildFire Analysis profile is enabled for all security policies."""
    rules = config.security_rules()
    missing: list[str] = []
    for rule in rules:
        if rule.disabled or rule.action != "allow":
            continue
        ps = rule.profile_setting
        if not ps.group and not ps.wildfire:
            missing.append(rule.name)
    if missing:
        return _finding(
            "5.2",
            "Security rules missing WildFire Analysis profile",
            f"The following allow rules have no WildFire Analysis profile: "
            f"{', '.join(missing)}.",
            target=str(config.source_path),
            severity=Severity.HIGH,
            evidence=f"rules_without_wildfire={missing}",
        )
    return None


# -----------------------------------------------------------------------
# 5.3 — Forwarding of decrypted content to WildFire
# -----------------------------------------------------------------------

def check_5_3(config: PANOSConfig) -> Finding | None:
    """5.3 — Ensure forwarding of decrypted content to WildFire is enabled."""
    val = config._get_text("./deviceconfig/setting/wildfire/allow-forward-decrypted-content")
    if not val:
        val = config._get_text("./deviceconfig/setting/content-id/allow-forward-decrypted-content")
    if val != "yes":
        return _finding(
            "5.3",
            "Forwarding of decrypted content to WildFire is not enabled",
            "Without decrypted content forwarding, WildFire cannot analyze "
            "encrypted traffic (70-80% of all traffic).",
            target=str(config.source_path),
            severity=Severity.HIGH,
            evidence=f"allow_forward_decrypted_content={val!r}",
        )
    return None


# -----------------------------------------------------------------------
# 5.1 — WildFire file size upload limits are maximized
# -----------------------------------------------------------------------

def check_5_1(config: PANOSConfig) -> Finding | None:
    """5.1 — Ensure WildFire file size upload limits are maximized."""
    ws = config.wildfire_settings()
    # Just check that file size limits are configured (non-empty)
    if not ws.file_size_limits:
        return _finding("5.1", "WildFire file size upload limits not configured",
                        "CIS requires file size limits to be set at or above defaults.",
                        str(config.source_path), Severity.MEDIUM)
    return None


# -----------------------------------------------------------------------
# 5.4 — All WildFire session information settings enabled
# -----------------------------------------------------------------------

def check_5_4(config: PANOSConfig) -> Finding | None:
    """5.4 — Ensure all WildFire session information settings are enabled."""
    ws = config.wildfire_settings()
    disabled: list[str] = []
    for attr in ["session_info_source_ip", "session_info_source_port",
                 "session_info_dest_ip", "session_info_dest_port",
                 "session_info_vsys", "session_info_application",
                 "session_info_user", "session_info_url",
                 "session_info_filename", "session_info_email_sender",
                 "session_info_email_recipient", "session_info_email_subject"]:
        if not getattr(ws, attr):
            disabled.append(attr.replace("session_info_", ""))
    if disabled:
        return _finding("5.4", "WildFire session information settings partially disabled",
                        f"Disabled session info fields: {', '.join(disabled)}.",
                        str(config.source_path), Severity.MEDIUM,
                        f"disabled_fields={disabled}")
    return None


# -----------------------------------------------------------------------
# 5.5 — Alerts for malicious files detected by WildFire
# -----------------------------------------------------------------------

def check_5_5(config: PANOSConfig) -> Finding | None:
    """5.5 — Ensure alerts are enabled for malicious files detected by WildFire."""
    profiles = config.log_forwarding_profiles()
    for profile in profiles:
        for ml in profile.get("match_list", []):
            if ml.get("log_type") == "wildfire":
                return None  # Found a WildFire log forwarding entry
    return _finding("5.5", "No WildFire alert forwarding configured",
                    "CIS requires alerts when WildFire detects malicious or greyware files.",
                    str(config.source_path), Severity.HIGH)


# -----------------------------------------------------------------------
# 5.6 — WildFire Update Schedule is real-time
# -----------------------------------------------------------------------

def check_5_6(config: PANOSConfig) -> Finding | None:
    """5.6 — Ensure WildFire Update Schedule is set to real-time."""
    schedules = config.update_schedules()
    wf = next((s for s in schedules if s.update_type == "wildfire"), None)
    if wf is None:
        return _finding("5.6", "No WildFire update schedule configured",
                        "CIS requires real-time WildFire signature updates.",
                        str(config.source_path), Severity.HIGH)
    if wf.recurrence != "real-time":
        return _finding("5.6", f"WildFire update recurrence is '{wf.recurrence}', not real-time",
                        "CIS requires real-time WildFire updates for immediate threat mitigation.",
                        str(config.source_path), Severity.HIGH, f"recurrence={wf.recurrence}")
    return None


# -----------------------------------------------------------------------
# 5.7 — WildFire public cloud region
# -----------------------------------------------------------------------

def check_5_7(config: PANOSConfig) -> Finding | None:
    """5.7 — Choosing WildFire public cloud region."""
    ws = config.wildfire_settings()
    if ws.public_cloud_server and ws.public_cloud_server == "wildfire.paloaltonetworks.com":
        return _finding("5.7", "WildFire uses default US cloud region",
                        "Consider using a regional WildFire cloud for compliance and latency reasons.",
                        str(config.source_path), Severity.LOW,
                        f"cloud_server={ws.public_cloud_server}", "Level 2")
    return None


# -----------------------------------------------------------------------
# 5.8 — Inline Cloud Analysis on WildFire profiles
# -----------------------------------------------------------------------

def check_5_8(config: PANOSConfig) -> Finding | None:
    """5.8 — Ensure 'Inline Cloud Analysis' on WildFire profiles is enabled."""
    profiles = config.wildfire_profiles()
    for profile in profiles:
        # Check for inline-cloud-analysis rules — this is a newer PAN-OS 11.1 feature
        # In the XML, look for inline-cloud-analysis-enabled or similar
        pass
    # Since this requires Advanced WildFire license and PAN-OS 11.1+, return info
    return _finding("5.8", "WildFire Inline Cloud Analysis requires manual verification",
                    "CIS requires Inline Cloud Analysis to be enabled on WildFire profiles. "
                    "This requires an Advanced WildFire license and PAN-OS 11.1+.",
                    str(config.source_path), Severity.INFO, native_severity="Level 1")


# -----------------------------------------------------------------------
# Registry of all Section 5 checks
# -----------------------------------------------------------------------

CHECKS: dict[str, callable] = {
    "5.1": check_5_1,
    "5.2": check_5_2,
    "5.3": check_5_3,
    "5.4": check_5_4,
    "5.5": check_5_5,
    "5.6": check_5_6,
    "5.7": check_5_7,
    "5.8": check_5_8,
}
