"""CIS Palo Alto Firewall 11 Benchmark module.

Orchestrates all 79 check functions against a PAN-OS configuration export
and returns structured Findings using the OpenWatcher data model.

Usage::

    from openwatcher.modules.panos.cis_benchmark import CISPANOSBenchmark

    module = CISPANOSBenchmark()
    findings = module.run(Path("running-config.xml"))
    for f in findings:
        print(f.control_id, f.severity, f.title)

Report generation::

    result = module.run_with_results(Path("running-config.xml"))
    from openwatcher.reporting.markdown import MarkdownReportGenerator
    report = MarkdownReportGenerator(result).full_report()
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import yaml

from openwatcher.core.models import (
    Benchmark,
    BenchmarkRunResult,
    Control,
    ControlResult,
    Finding,
)
from openwatcher.core.severity import BenchmarkFramework, ControlStatus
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


# ---------------------------------------------------------------------------
# Merge all check registries into a single dispatch table
# ---------------------------------------------------------------------------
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

# Path to the YAML benchmark definition
_YAML_PATH = (
    Path(__file__).resolve().parents[4] / "benchmarks" / "cis" / "cis_palo_alto_fw11_v1.2.0.yaml"
)


def _load_yaml_metadata() -> dict[str, dict]:
    """Load per-control metadata from the CIS benchmark YAML file."""
    if not _YAML_PATH.exists():
        return {}
    with open(_YAML_PATH, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not data or "rules" not in data:
        return {}
    return {str(rule["id"]): rule for rule in data["rules"]}


def _build_controls() -> dict[str, Control]:
    """Build Control objects enriched with YAML metadata."""
    yaml_meta = _load_yaml_metadata()

    section_map = {
        "1": "Device Setup", "2": "User Identification",
        "3": "High Availability", "4": "Dynamic Updates",
        "5": "WildFire", "6": "Security Profiles",
        "7": "Security Policies", "8": "Decryption",
    }

    controls: dict[str, Control] = {}
    for control_id, check_fn in _ALL_CHECKS.items():
        # Fallback title from docstring
        doc = check_fn.__doc__ or ""
        fallback_title = doc.split("—", 1)[1].strip().rstrip(".") if "—" in doc else doc.strip()

        section_key = control_id.split(".")[0]
        fallback_section = section_map.get(section_key, "Unknown")

        meta = yaml_meta.get(control_id, {})

        controls[control_id] = Control(
            id=control_id,
            benchmark_id="CIS_PANOS_11",
            title=meta.get("title", fallback_title),
            description=meta.get("description", ""),
            section=meta.get("section", fallback_section),
            subsection=meta.get("subsection", ""),
            level=meta.get("profile", "Level 1"),
            assessment_status=meta.get("assessment_status", "Automated"),
            rationale=meta.get("rationale", ""),
            remediation=meta.get("remediation", ""),
            audit=meta.get("audit", ""),
            impact=meta.get("impact", ""),
            default_value=meta.get("default_value", ""),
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

    def run_with_results(self, target: Path) -> BenchmarkRunResult:
        """Run all checks and return complete results including passes.

        This method returns a BenchmarkRunResult that captures every control's
        outcome (pass, fail, or error), making it suitable for report generation.

        Args:
            target: Path to the running-config.xml file.

        Returns:
            BenchmarkRunResult with per-control pass/fail status.
        """
        started_at = datetime.now(tz=timezone.utc)
        config = PANOSConfig.from_file(target)

        control_results: list[ControlResult] = []
        for control_id, check_fn in _ALL_CHECKS.items():
            control = _CONTROLS[control_id]
            try:
                result = check_fn(config)
                if result is not None:
                    control_results.append(ControlResult(
                        control=control,
                        status=ControlStatus.FAIL,
                        finding=result,
                    ))
                else:
                    control_results.append(ControlResult(
                        control=control,
                        status=ControlStatus.PASS,
                    ))
            except Exception as exc:
                # Don't crash the whole run on a single check failure
                control_results.append(ControlResult(
                    control=control,
                    status=ControlStatus.ERROR,
                    finding=Finding(
                        control_id=control_id,
                        benchmark_id="CIS_PANOS_11",
                        target=str(target),
                        title=f"Check error: {control.title}",
                        detail=f"Check raised an exception: {exc}",
                    ),
                ))

        completed_at = datetime.now(tz=timezone.utc)
        return BenchmarkRunResult(
            benchmark=_BENCHMARK,
            target=str(target),
            started_at=started_at,
            completed_at=completed_at,
            control_results=control_results,
        )

    @property
    def implemented_check_count(self) -> int:
        """Number of CIS controls with implemented check functions."""
        return len(_ALL_CHECKS)

    @property
    def total_control_count(self) -> int:
        """Total number of controls in the CIS benchmark."""
        return 79


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        description="CIS Palo Alto Firewall 11 Benchmark Assessment",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  %(prog)s --config running-config.xml
  %(prog)s --config running-config.xml --format executive --report exec-report.md
  %(prog)s --config running-config.xml --format admin --report admin-report.md
""",
    )
    parser.add_argument(
        "--config", required=True, type=Path,
        help="Path to the PAN-OS running-config.xml export",
    )
    parser.add_argument(
        "--report", type=Path, default=None,
        help="Output file path (default: stdout)",
    )
    parser.add_argument(
        "--format", choices=["executive", "admin", "full"], default="full",
        dest="report_format",
        help="Report format: executive (auditor), admin (remediation), full (both)",
    )
    args = parser.parse_args()

    if not args.config.exists():
        print(f"Error: config file not found: {args.config}", file=sys.stderr)
        sys.exit(1)

    module = CISPANOSBenchmark()
    result = module.run_with_results(args.config)

    from openwatcher.reporting.markdown import MarkdownReportGenerator
    gen = MarkdownReportGenerator(result)

    if args.report_format == "executive":
        output = gen.executive_report()
    elif args.report_format == "admin":
        output = gen.admin_report()
    else:
        output = gen.full_report()

    if args.report:
        args.report.write_text(output, encoding="utf-8")
        print(f"Report written to {args.report}", file=sys.stderr)
    else:
        print(output)
