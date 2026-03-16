from datetime import datetime, timezone

import pytest

from openwatcher.core.models import Benchmark, Control, Finding, Run
from openwatcher.core.severity import (
    BenchmarkFramework,
    FindingStatus,
    RunStatus,
    Severity,
)


# ---------------------------------------------------------------------------
# Severity ordering
# ---------------------------------------------------------------------------

def test_severity_ordering():
    assert Severity.CRITICAL > Severity.HIGH
    assert Severity.HIGH > Severity.MEDIUM
    assert Severity.MEDIUM > Severity.LOW
    assert Severity.LOW > Severity.INFO

def test_severity_sorted():
    severities = [Severity.HIGH, Severity.CRITICAL, Severity.INFO, Severity.LOW, Severity.MEDIUM]
    assert sorted(severities) == [
        Severity.INFO,
        Severity.LOW,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.CRITICAL,
    ]

def test_severity_is_string():
    # str(Enum) compatibility — useful for serialization
    assert Severity.HIGH == "high"


# ---------------------------------------------------------------------------
# Benchmark
# ---------------------------------------------------------------------------

def test_benchmark_creation():
    b = Benchmark(
        id="CIS_PANOS_11.0",
        name="CIS Palo Alto Firewall 11 Benchmark",
        version="1.0.0",
        framework=BenchmarkFramework.CIS,
        source_url="https://example.com/cis-panos",
    )
    assert b.id == "CIS_PANOS_11.0"
    assert b.framework == BenchmarkFramework.CIS

def test_benchmark_source_url_optional():
    b = Benchmark(
        id="CUSTOM_001",
        name="Internal Checks",
        version="0.1",
        framework=BenchmarkFramework.CUSTOM,
    )
    assert b.source_url == ""


# ---------------------------------------------------------------------------
# Control
# ---------------------------------------------------------------------------

def test_control_creation():
    c = Control(
        id="1.1.1",
        benchmark_id="CIS_PANOS_11.0",
        title="Ensure management interface uses HTTPS only",
        section="Management Plane",
        level="L1",
        remediation="Disable HTTP on the management interface.",
    )
    assert c.id == "1.1.1"
    assert c.level == "L1"

def test_control_optional_fields_default_empty():
    c = Control(id="1.2", benchmark_id="CIS_PANOS_11.0", title="Some control")
    assert c.description == ""
    assert c.rationale == ""
    assert c.remediation == ""


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------

def test_finding_defaults():
    f = Finding(
        control_id="1.1.1",
        benchmark_id="CIS_PANOS_11.0",
        target="/exports/fw01.xml",
        title="HTTP enabled on management interface",
        detail="The management interface permits HTTP traffic.",
    )
    assert f.severity == Severity.MEDIUM
    assert f.status == FindingStatus.NEW
    assert f.evidence == ""
    assert f.run_id == ""
    assert isinstance(f.id, str) and len(f.id) == 36  # UUID4 format
    assert f.first_seen.tzinfo == timezone.utc

def test_finding_ids_are_unique():
    f1 = Finding(control_id="1.1", benchmark_id="B", target="t", title="T", detail="D")
    f2 = Finding(control_id="1.1", benchmark_id="B", target="t", title="T", detail="D")
    assert f1.id != f2.id

def test_finding_custom_severity():
    f = Finding(
        control_id="1.1.1",
        benchmark_id="CIS_PANOS_11.0",
        target="/exports/fw01.xml",
        title="Telnet enabled",
        detail="Telnet is enabled on the management interface.",
        severity=Severity.CRITICAL,
        native_severity="Level 1",
    )
    assert f.severity == Severity.CRITICAL
    assert f.native_severity == "Level 1"


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

def test_run_defaults():
    r = Run(
        module="panos.cis_benchmark",
        target="/exports/fw01.xml",
        benchmark_id="CIS_PANOS_11.0",
    )
    assert r.status == RunStatus.RUNNING
    assert r.completed_at is None
    assert r.finding_count == 0
    assert r.error is None
    assert isinstance(r.id, str) and len(r.id) == 36

def test_run_ids_are_unique():
    r1 = Run(module="m", target="t", benchmark_id="b")
    r2 = Run(module="m", target="t", benchmark_id="b")
    assert r1.id != r2.id

def test_run_can_be_completed():
    r = Run(module="panos.cis_benchmark", target="/exports/fw01.xml", benchmark_id="CIS_PANOS_11.0")
    r.status = RunStatus.COMPLETED
    r.completed_at = datetime.now(tz=timezone.utc)
    r.finding_count = 7
    assert r.status == RunStatus.COMPLETED
    assert r.finding_count == 7


# ---------------------------------------------------------------------------
# FindingStatus transitions (value checks)
# ---------------------------------------------------------------------------

def test_finding_status_values():
    assert FindingStatus.NEW == "new"
    assert FindingStatus.RESOLVED == "resolved"
    assert FindingStatus.SUPPRESSED == "suppressed"
