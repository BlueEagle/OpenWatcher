"""CIS Section 4 — Dynamic Updates checks."""
from __future__ import annotations

from openwatcher.core.models import Finding
from openwatcher.core.severity import Severity
from openwatcher.modules.panos.parser import PANOSConfig

BENCHMARK_ID = "CIS_PANOS_11"


def _finding(control_id, title, detail, target, severity=Severity.MEDIUM, evidence="", native_severity="Level 1"):
    return Finding(control_id=control_id, benchmark_id=BENCHMARK_ID, target=target,
                   title=title, detail=detail, evidence=evidence, severity=severity, native_severity=native_severity)


def check_4_1(config: PANOSConfig) -> Finding | None:
    """4.1 — Ensure Antivirus Update Schedule is set to download and install hourly."""
    schedules = config.update_schedules()
    av = next((s for s in schedules if s.update_type == "anti-virus"), None)
    if av is None:
        return _finding("4.1", "No antivirus update schedule configured",
                        "CIS requires hourly AV updates.", str(config.source_path), Severity.HIGH)
    if av.recurrence != "hourly":
        return _finding("4.1", f"Antivirus update recurrence is '{av.recurrence}', not hourly",
                        "CIS requires hourly antivirus updates to quickly mitigate new threats.",
                        str(config.source_path), Severity.HIGH, f"recurrence={av.recurrence}")
    if av.action != "download-and-install":
        return _finding("4.1", f"Antivirus update action is '{av.action}', not download-and-install",
                        "Updates should auto-install, not just download.",
                        str(config.source_path), Severity.MEDIUM, f"action={av.action}")
    return None


def check_4_2(config: PANOSConfig) -> Finding | None:
    """4.2 — Ensure App+Threats Update Schedule is daily or shorter."""
    schedules = config.update_schedules()
    threats = next((s for s in schedules if s.update_type == "threats"), None)
    if threats is None:
        return _finding("4.2", "No applications and threats update schedule configured",
                        "CIS requires daily or more frequent App+Threats updates.",
                        str(config.source_path), Severity.HIGH)
    allowed = {"hourly", "daily", "every-30-mins", "real-time"}
    if threats.recurrence not in allowed:
        return _finding("4.2", f"App+Threats update recurrence is '{threats.recurrence}'",
                        f"CIS requires daily or shorter intervals. Allowed: {', '.join(sorted(allowed))}.",
                        str(config.source_path), Severity.HIGH, f"recurrence={threats.recurrence}")
    return None


CHECKS: dict[str, callable] = {
    "4.1": check_4_1,
    "4.2": check_4_2,
}
