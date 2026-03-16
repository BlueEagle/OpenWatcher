from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from .severity import BenchmarkFramework, FindingStatus, RunStatus, Severity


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
    level: str = ""                # native benchmark tier: "L1", "L2", "CAT I", "CAT II"
    rationale: str = ""            # why this control matters
    remediation: str = ""          # how to fix a failure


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
