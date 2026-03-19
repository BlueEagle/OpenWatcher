from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from .severity import (
    BenchmarkFramework,
    ControlStatus,
    FindingStatus,
    RunStatus,
    Severity,
)


def _now() -> datetime:
    return datetime.now(tz=timezone.utc)


def _uuid() -> str:
    return str(uuid.uuid4())


@dataclass
class Benchmark:
    """A security standard or framework being assessed against.

    Examples: CIS Palo Alto Firewall 11.0, DISA STIG for PAN-OS, NIST 800-53.
    Benchmark records are typically defined once per module and referenced by
    Control and Finding objects.
    """
    id: str                        # stable slug, e.g. "CIS_PANOS_11.0"
    name: str                      # human name, e.g. "CIS Palo Alto Firewall 11 Benchmark"
    version: str                   # benchmark document version, e.g. "1.0.0"
    framework: BenchmarkFramework
    source_url: str = ""           # URL or path to the benchmark document


@dataclass
class Control:
    """A single requirement within a benchmark.

    Controls carry the static knowledge about a rule: what it checks,
    why it matters, and how to fix it. This content does not change
    between runs — it lives here, not on Finding.
    """
    id: str                        # benchmark-native ID, e.g. "1.1.1", "V-12345"
    benchmark_id: str              # FK -> Benchmark.id
    title: str
    description: str = ""          # full text of the requirement
    section: str = ""              # top-level grouping, e.g. "Management Plane"
    subsection: str = ""           # finer grouping, e.g. "General Settings"
    level: str = ""                # native benchmark tier: "L1", "L2", "CAT I", "CAT II"
    assessment_status: str = ""    # "Automated" or "Manual"
    rationale: str = ""            # why this control matters
    remediation: str = ""          # how to fix a failure
    audit: str = ""                # manual audit procedure
    impact: str = ""               # operational impact of applying control
    default_value: str = ""        # vendor default setting


@dataclass
class Finding:
    """The result of evaluating a single control against a target.

    Findings are produced by modules and consumed by the agent runtime,
    state store, and LLM layer. The severity field uses the normalized
    OpenWatcher scale; native_severity preserves the original benchmark
    language for compliance reporting.
    """
    control_id: str                # FK -> Control.id
    benchmark_id: str              # denormalized from Control for query convenience
    target: str                    # assessed asset: file path, hostname, asset ID
    title: str                     # short description of what failed
    detail: str                    # full explanation of the failure

    evidence: str = ""             # raw config value or snippet that triggered the finding
    severity: Severity = Severity.MEDIUM
    native_severity: str = ""      # original benchmark text, e.g. "Level 1", "CAT II"
    status: FindingStatus = FindingStatus.NEW

    id: str = field(default_factory=_uuid)
    run_id: str = ""               # set by the agent runtime after Run is created
    first_seen: datetime = field(default_factory=_now)
    last_seen: datetime = field(default_factory=_now)


@dataclass
class Run:
    """A single execution of a module against a target.

    Created by the agent runtime before modules are invoked. The run_id
    is stamped onto every Finding produced during the run. completed_at
    and finding_count are populated when the run finishes.
    """
    module: str                    # dotted path, e.g. "panos.cis_benchmark"
    target: str                    # what was assessed
    benchmark_id: str

    id: str = field(default_factory=_uuid)
    started_at: datetime = field(default_factory=_now)
    completed_at: Optional[datetime] = None
    status: RunStatus = field(default=RunStatus.RUNNING)
    finding_count: int = 0
    error: Optional[str] = None    # populated if the run failed with an exception


@dataclass
class ControlResult:
    """Result of evaluating a single control — pass or fail with optional finding."""
    control: Control
    status: ControlStatus
    finding: Optional[Finding] = None


@dataclass
class BenchmarkRunResult:
    """Complete results of a benchmark run, suitable for report generation.

    Captures both passes and failures so reports can show every control.
    """
    benchmark: Benchmark
    target: str
    started_at: datetime
    completed_at: datetime
    control_results: list[ControlResult] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.control_results)

    @property
    def passed(self) -> int:
        return sum(1 for cr in self.control_results if cr.status == ControlStatus.PASS)

    @property
    def failed(self) -> int:
        return sum(1 for cr in self.control_results if cr.status == ControlStatus.FAIL)

    @property
    def not_assessed(self) -> int:
        return sum(1 for cr in self.control_results if cr.status == ControlStatus.NOT_ASSESSED)

    @property
    def errored(self) -> int:
        return sum(1 for cr in self.control_results if cr.status == ControlStatus.ERROR)

    @property
    def pass_rate(self) -> float:
        """Compliance rate as percentage, excluding not-assessed controls."""
        assessed = self.total - self.not_assessed
        if assessed == 0:
            return 0.0
        return self.passed / assessed * 100

    def by_section(self) -> dict[str, list[ControlResult]]:
        """Group results by section name, preserving insertion order."""
        sections: dict[str, list[ControlResult]] = {}
        for cr in self.control_results:
            sections.setdefault(cr.control.section, []).append(cr)
        return sections

    def failed_by_severity(self) -> dict[Severity, list[ControlResult]]:
        """Group failed results by severity (highest first)."""
        by_sev: dict[Severity, list[ControlResult]] = {}
        for cr in self.control_results:
            if cr.status == ControlStatus.FAIL and cr.finding:
                by_sev.setdefault(cr.finding.severity, []).append(cr)
        return dict(sorted(by_sev.items(), key=lambda x: x[0], reverse=True))
