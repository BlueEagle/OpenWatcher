"""CIS Palo Alto Firewall 11 Benchmark module.

Orchestrates all 79 check functions against a PAN-OS configuration export
and returns structured Findings using the OpenWatcher data model.

Usage::

    from openwatcher.modules.panos.cis_benchmark import CISPANOSBenchmark

    module = CISPANOSBenchmark()
    findings = module.run(Path("running-config.xml"))
    for f in findings:
        print(f.control_id, f.severity, f.title)
"""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from openwatcher.core.models import Benchmark, Control, Finding
from openwatcher.core.severity import BenchmarkFramework
from openwatcher.modules.base import BaseModule
from openwatcher.modules.panos.parser import PANOSConfig

# Import check registries from each section
from openwatcher.modules.panos.checks.device_setup import CHECKS as S1
from openwatcher.modules.panos.checks.user_identification import CHECKS as S2
from openwatcher.modules.panos.checks.high_availability import CHECKS as S3
from openwatcher.modules.panos.checks.dynamic_updates import CHECKS as S4
from openwatcher.modules.panos.checks.wildfire import CHECKS as S5
from openwatcher.modules.panos.checks.security_profiles import CHECKS as S6
from openwatcher.modules.panos.checks.security_policies import CHECKS as S7
from openwatcher.modules.panos.checks.decryption import CHECKS as S8


# Merge all check registries into a single dispatch table
_ALL_CHECKS: dict[str, Callable] = {}
_ALL_CHECKS.update(S1)
_ALL_CHECKS.update(S2)
_ALL_CHECKS.update(S3)
_ALL_CHECKS.update(S4)
_ALL_CHECKS.update(S5)
_ALL_CHECKS.update(S6)
_ALL_CHECKS.update(S7)
_ALL_CHECKS.update(S8)


_BENCHMARK = Benchmark(
    id="CIS_PANOS_11",
    name="CIS Palo Alto Firewall 11 Benchmark",
    version="1.2.0",
    framework=BenchmarkFramework.CIS,
    source_url="https://www.cisecurity.org/benchmark/palo_alto_networks",
)


# Build Control definitions dynamically for every registered check.
# Section and level are derived from the check function's docstring or
# set explicitly. For brevity, we auto-generate from the check registry.
def _build_controls() -> dict[str, Control]:
    """Build Control objects for every implemented check."""
    controls: dict[str, Control] = {}
    section_map = {
        "1": "Device Setup", "2": "User Identification",
        "3": "High Availability", "4": "Dynamic Updates",
        "5": "WildFire", "6": "Security Profiles",
        "7": "Security Policies", "8": "Decryption",
    }
    for control_id, check_fn in _ALL_CHECKS.items():
        # Extract title from docstring (format: "X.Y — Title")
        doc = check_fn.__doc__ or ""
        title = doc.split("—", 1)[1].strip().rstrip(".") if "—" in doc else doc.strip()
        # Determine section from first digit
        section_key = control_id.split(".")[0]
        section = section_map.get(section_key, "Unknown")
        # Level — default L1, check_fn can override via native_severity
        level = "L1"
        controls[control_id] = Control(
            id=control_id,
            benchmark_id="CIS_PANOS_11",
            title=title,
            section=section,
            level=level,
        )
    return controls


_CONTROLS = _build_controls()


class CISPANOSBenchmark(BaseModule):
    """CIS Palo Alto Firewall 11 Benchmark v1.2.0 assessment module.

    Runs all 79 implemented checks against a PAN-OS running configuration
    export and returns findings for any controls that are not met.
    """

    @property
    def benchmark(self) -> Benchmark:
        return _BENCHMARK

    @property
    def controls(self) -> dict[str, Control]:
        return _CONTROLS

    def run(self, target: Path) -> list[Finding]:
        """Run all implemented CIS checks against a PAN-OS config export.

        Args:
            target: Path to the running-config.xml file.

        Returns:
            List of findings for controls that failed. Empty list = all passed.
        """
        config = PANOSConfig.from_file(target)
        findings: list[Finding] = []

        for control_id, check_fn in _ALL_CHECKS.items():
            result = check_fn(config)
            if result is not None:
                findings.append(result)

        return findings

    @property
    def implemented_check_count(self) -> int:
        """Number of CIS controls with implemented check functions."""
        return len(_ALL_CHECKS)

    @property
    def total_control_count(self) -> int:
        """Total number of controls in the CIS benchmark."""
        return 79
