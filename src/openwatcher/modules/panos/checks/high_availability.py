"""CIS Section 3 — High Availability checks."""
from __future__ import annotations

from openwatcher.core.models import Finding
from openwatcher.core.severity import Severity
from openwatcher.modules.panos.parser import PANOSConfig

BENCHMARK_ID = "CIS_PANOS_11"


def _finding(control_id, title, detail, target, severity=Severity.MEDIUM, evidence="", native_severity="Level 1"):
    return Finding(control_id=control_id, benchmark_id=BENCHMARK_ID, target=target,
                   title=title, detail=detail, evidence=evidence, severity=severity, native_severity=native_severity)


def check_3_1(config: PANOSConfig) -> Finding | None:
    """3.1 — Ensure a fully-synchronized HA peer is configured."""
    ha = config.ha_config()
    if not ha.enabled:
        return _finding("3.1", "High Availability is not configured",
                        "CIS requires an HA peer with session synchronization for availability.",
                        str(config.source_path), Severity.MEDIUM)
    if not ha.session_sync_enabled:
        return _finding("3.1", "HA session synchronization is not enabled",
                        "HA is configured but session sync is disabled.",
                        str(config.source_path), Severity.MEDIUM,
                        f"session_sync_enabled={ha.session_sync_enabled}")
    return None


def check_3_2(config: PANOSConfig) -> Finding | None:
    """3.2 — Ensure HA requires Link Monitoring and/or Path Monitoring."""
    ha = config.ha_config()
    if not ha.enabled:
        return None  # HA not configured — not applicable
    if not ha.link_monitoring_enabled and not ha.path_monitoring_enabled:
        return _finding("3.2", "HA Link and Path Monitoring are both disabled",
                        "Without monitoring, failover only occurs on complete device failure.",
                        str(config.source_path), Severity.MEDIUM,
                        f"link_monitoring={ha.link_monitoring_enabled}, path_monitoring={ha.path_monitoring_enabled}")
    return None


def check_3_3(config: PANOSConfig) -> Finding | None:
    """3.3 — Ensure 'Passive Link State' is auto and 'Preemptive' is disabled."""
    ha = config.ha_config()
    if not ha.enabled:
        return None
    issues: list[str] = []
    if ha.passive_link_state and ha.passive_link_state != "auto":
        issues.append(f"passive_link_state={ha.passive_link_state} (should be 'auto')")
    if ha.preemptive:
        issues.append("preemptive=yes (should be disabled)")
    if issues:
        return _finding("3.3", "HA Passive Link State / Preemptive misconfigured",
                        f"CIS requires passive_link_state=auto and preemptive=disabled. {'; '.join(issues)}",
                        str(config.source_path), Severity.MEDIUM, "; ".join(issues))
    return None


CHECKS: dict[str, callable] = {
    "3.1": check_3_1,
    "3.2": check_3_2,
    "3.3": check_3_3,
}
