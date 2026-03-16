"""CIS Section 7 — Security Policies checks.

Covers: Application policies (7.1), service=ANY (7.2),
threat intelligence deny rules (7.3), default policy logging (7.4).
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
# 7.1 — Application security policies on untrusted-to-trusted traffic
# -----------------------------------------------------------------------

def check_7_1(config: PANOSConfig) -> Finding | None:
    """7.1 — Ensure application security policies exist when allowing traffic from an untrusted zone to a more trusted zone."""
    rules = config.security_rules()
    app_any_rules: list[str] = []
    for rule in rules:
        if rule.disabled or rule.action != "allow":
            continue
        if "any" in rule.applications:
            app_any_rules.append(rule.name)
    if app_any_rules:
        return _finding(
            "7.1",
            "Allow rules with application=any detected",
            f"CIS requires specific applications in security policies rather than 'any'. "
            f"Rules with application=any: {', '.join(app_any_rules)}.",
            target=str(config.source_path),
            severity=Severity.HIGH,
            evidence=f"rules_with_app_any={app_any_rules}",
            native_severity="Level 2",
        )
    return None


# -----------------------------------------------------------------------
# 7.2 — No service=ANY on allow rules
# -----------------------------------------------------------------------

def check_7_2(config: PANOSConfig) -> Finding | None:
    """7.2 — Ensure 'Service setting of ANY' in a security policy allowing traffic does not exist."""
    rules = config.security_rules()
    service_any_rules: list[str] = []
    for rule in rules:
        if rule.disabled or rule.action != "allow":
            continue
        if "any" in rule.services:
            service_any_rules.append(rule.name)
    if service_any_rules:
        return _finding(
            "7.2",
            "Allow rules with service=any detected",
            f"Service set to 'any' allows port scanning and App-ID cache pollution. "
            f"Use 'application-default' instead. "
            f"Rules: {', '.join(service_any_rules)}.",
            target=str(config.source_path),
            severity=Severity.HIGH,
            evidence=f"rules_with_service_any={service_any_rules}",
        )
    return None


# -----------------------------------------------------------------------
# Registry of all Section 7 checks
# -----------------------------------------------------------------------

# -----------------------------------------------------------------------
# 7.3 — Deny rules for Trusted Threat Intelligence Sources
# -----------------------------------------------------------------------

def check_7_3(config: PANOSConfig) -> Finding | None:
    """7.3 — Ensure Security Policy denying traffic to/from Trusted Threat Intelligence Sources exists."""
    rules = config.security_rules()
    # Look for deny/drop rules referencing EDLs or known threat intelligence objects
    has_ti_deny = False
    ti_keywords = {"malicious", "high-risk", "tor", "bulletproof", "panw", "edl", "threat-intelligence"}
    for rule in rules:
        if rule.action in ("deny", "drop", "reset-both", "reset-client", "reset-server"):
            rule_text = (rule.name + " ".join(rule.sources) + " ".join(rule.destinations)).lower()
            if any(kw in rule_text for kw in ti_keywords):
                has_ti_deny = True
                break
    if not has_ti_deny:
        return _finding(
            "7.3",
            "No security policy blocking Trusted Threat Intelligence Sources",
            "CIS requires deny rules for traffic to/from known malicious IP addresses "
            "(Palo Alto Networks EDLs: Known Malicious, High Risk, Tor Exit, Bulletproof IPs).",
            target=str(config.source_path),
            severity=Severity.HIGH,
        )
    return None


# -----------------------------------------------------------------------
# 7.4 — Logging on built-in default security policies
# -----------------------------------------------------------------------

def check_7_4(config: PANOSConfig) -> Finding | None:
    """7.4 — Ensure logging is enabled on built-in default security policies."""
    # Default policies (intrazone-default, interzone-default) are under
    # vsys/entry/rulebase/default-security-rules
    vsys_el = config._vsys_entry("vsys1")
    if vsys_el is None:
        return None
    defaults = vsys_el.findall("./rulebase/default-security-rules/rules/entry")
    if not defaults:
        return _finding(
            "7.4",
            "Default security policies logging could not be verified",
            "CIS requires Log at Session End on intrazone-default and interzone-default policies. "
            "These policies were not found in the config — they may use PAN-OS defaults (logging disabled).",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
        )
    no_logging: list[str] = []
    for entry in defaults:
        name = entry.get("name", "")
        log_end = entry.find("log-end")
        if log_end is None or (log_end.text and log_end.text.strip() != "yes"):
            no_logging.append(name)
    if no_logging:
        return _finding(
            "7.4",
            f"Default security policies without session-end logging: {', '.join(no_logging)}",
            "CIS requires Log at Session End on default policies for forensics and threat hunting.",
            target=str(config.source_path),
            severity=Severity.MEDIUM,
            evidence=f"no_logging={no_logging}",
        )
    return None


CHECKS: dict[str, callable] = {
    "7.1": check_7_1,
    "7.2": check_7_2,
    "7.3": check_7_3,
    "7.4": check_7_4,
}
