"""Tests for the reporting package and BenchmarkRunResult model."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from openwatcher.core.models import (
    Benchmark,
    BenchmarkRunResult,
    Control,
    ControlResult,
    Finding,
)
from openwatcher.core.severity import (
    BenchmarkFramework,
    ControlStatus,
    Severity,
)
from openwatcher.reporting.markdown import MarkdownReportGenerator


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _make_control(
    control_id: str,
    title: str = "Test control",
    section: str = "Device Setup",
    subsection: str = "General",
    level: str = "Level 1",
    assessment_status: str = "Automated",
    remediation: str = "Fix it by doing X.",
    rationale: str = "This matters because Y.",
    audit: str = "Navigate to Z and verify.",
) -> Control:
    return Control(
        id=control_id,
        benchmark_id="CIS_TEST",
        title=title,
        section=section,
        subsection=subsection,
        level=level,
        assessment_status=assessment_status,
        remediation=remediation,
        rationale=rationale,
        audit=audit,
    )


def _make_finding(
    control_id: str,
    severity: Severity = Severity.MEDIUM,
    evidence: str = "some_setting=bad_value",
) -> Finding:
    return Finding(
        control_id=control_id,
        benchmark_id="CIS_TEST",
        target="test.xml",
        title=f"Failure for {control_id}",
        detail=f"Control {control_id} is not compliant.",
        evidence=evidence,
        severity=severity,
        native_severity="Level 1",
    )


def _make_benchmark() -> Benchmark:
    return Benchmark(
        id="CIS_TEST",
        name="CIS Test Benchmark",
        version="1.0.0",
        framework=BenchmarkFramework.CIS,
        source_url="https://example.com",
    )


_DEFAULT_PASS = ["1.1", "1.2", "1.3"]
_DEFAULT_FAIL = ["2.1", "2.2"]


def _make_run_result(
    pass_ids: list[str] | None = None,
    fail_ids: list[str] | None = None,
    fail_severities: dict[str, Severity] | None = None,
) -> BenchmarkRunResult:
    """Build a BenchmarkRunResult with specified passes and failures.

    When called with no arguments, uses 3 passes and 2 failures (total=5).
    When called with explicit lists, uses exactly those lists.
    """
    if pass_ids is None and fail_ids is None:
        pass_ids = _DEFAULT_PASS
        fail_ids = _DEFAULT_FAIL
    else:
        pass_ids = pass_ids if pass_ids is not None else []
        fail_ids = fail_ids if fail_ids is not None else []
    fail_severities = fail_severities or {}

    results: list[ControlResult] = []
    for cid in pass_ids:
        results.append(ControlResult(
            control=_make_control(cid, title=f"Control {cid}", section="Section A"),
            status=ControlStatus.PASS,
        ))
    for cid in fail_ids:
        sev = fail_severities.get(cid, Severity.MEDIUM)
        results.append(ControlResult(
            control=_make_control(
                cid, title=f"Control {cid}", section="Section B",
                remediation=f"Fix {cid} by doing X.",
                rationale=f"Control {cid} matters.",
            ),
            status=ControlStatus.FAIL,
            finding=_make_finding(cid, severity=sev),
        ))

    return BenchmarkRunResult(
        benchmark=_make_benchmark(),
        target="test-config.xml",
        started_at=datetime(2026, 3, 16, 12, 0, 0, tzinfo=timezone.utc),
        completed_at=datetime(2026, 3, 16, 12, 0, 5, tzinfo=timezone.utc),
        control_results=results,
    )


# ---------------------------------------------------------------------------
# BenchmarkRunResult tests
# ---------------------------------------------------------------------------

class TestBenchmarkRunResult:

    def test_total(self):
        r = _make_run_result()
        assert r.total == 5

    def test_passed(self):
        r = _make_run_result()
        assert r.passed == 3

    def test_failed(self):
        r = _make_run_result()
        assert r.failed == 2

    def test_not_assessed_zero(self):
        r = _make_run_result()
        assert r.not_assessed == 0

    def test_pass_rate(self):
        r = _make_run_result()
        assert r.pass_rate == pytest.approx(60.0)

    def test_pass_rate_all_pass(self):
        r = _make_run_result(pass_ids=["1.1", "1.2"], fail_ids=[])
        assert r.pass_rate == pytest.approx(100.0)

    def test_pass_rate_all_fail(self):
        r = _make_run_result(pass_ids=[], fail_ids=["1.1", "1.2"])
        assert r.pass_rate == pytest.approx(0.0)

    def test_pass_rate_empty(self):
        r = BenchmarkRunResult(
            benchmark=_make_benchmark(),
            target="x",
            started_at=datetime.now(tz=timezone.utc),
            completed_at=datetime.now(tz=timezone.utc),
        )
        assert r.pass_rate == 0.0

    def test_by_section(self):
        r = _make_run_result()
        sections = r.by_section()
        assert "Section A" in sections
        assert "Section B" in sections
        assert len(sections["Section A"]) == 3
        assert len(sections["Section B"]) == 2

    def test_failed_by_severity(self):
        r = _make_run_result(
            fail_ids=["2.1", "2.2", "2.3"],
            fail_severities={"2.1": Severity.HIGH, "2.2": Severity.HIGH, "2.3": Severity.LOW},
        )
        by_sev = r.failed_by_severity()
        assert Severity.HIGH in by_sev
        assert len(by_sev[Severity.HIGH]) == 2
        assert Severity.LOW in by_sev
        assert len(by_sev[Severity.LOW]) == 1


class TestControlResult:

    def test_pass_result(self):
        cr = ControlResult(
            control=_make_control("1.1"),
            status=ControlStatus.PASS,
        )
        assert cr.status == ControlStatus.PASS
        assert cr.finding is None

    def test_fail_result(self):
        finding = _make_finding("1.1")
        cr = ControlResult(
            control=_make_control("1.1"),
            status=ControlStatus.FAIL,
            finding=finding,
        )
        assert cr.status == ControlStatus.FAIL
        assert cr.finding is finding


# ---------------------------------------------------------------------------
# MarkdownReportGenerator tests
# ---------------------------------------------------------------------------

class TestExecutiveReport:

    def test_contains_header(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).executive_report()
        assert "CIS Test Benchmark" in report
        assert "Assessment Report" in report

    def test_contains_summary_table(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).executive_report()
        assert "Executive Summary" in report
        assert "Total Controls" in report
        assert "Compliance Rate" in report
        assert "60.0%" in report

    def test_contains_severity_table(self):
        r = _make_run_result(
            fail_ids=["2.1"],
            fail_severities={"2.1": Severity.HIGH},
        )
        report = MarkdownReportGenerator(r).executive_report()
        assert "Findings by Severity" in report
        assert "High" in report

    def test_contains_section_compliance(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).executive_report()
        assert "Compliance by Section" in report
        assert "Section A" in report
        assert "Section B" in report

    def test_contains_per_control_table(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).executive_report()
        assert "Assessment Results by Section" in report
        # Check control IDs appear
        assert "1.1" in report
        assert "2.1" in report
        # Check status indicators
        assert "PASS" in report
        assert "FAIL" in report

    def test_level_shown(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).executive_report()
        assert "L1" in report


class TestAdminReport:

    def test_contains_header(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).admin_report()
        assert "CIS Test Benchmark" in report

    def test_contains_summary(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).admin_report()
        assert "2" in report  # 2 failed
        assert "60.0%" in report

    def test_contains_remediation(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).admin_report()
        assert "Remediation" in report
        assert "Fix 2.1 by doing X." in report
        assert "Fix 2.2 by doing X." in report

    def test_contains_evidence(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).admin_report()
        assert "Evidence Found" in report
        assert "some_setting=bad_value" in report

    def test_contains_rationale(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).admin_report()
        assert "Rationale" in report
        assert "Control 2.1 matters" in report

    def test_contains_control_id_heading(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).admin_report()
        # Control IDs should appear as section headings
        assert "2.1 —" in report
        assert "2.2 —" in report

    def test_no_findings_message(self):
        r = _make_run_result(pass_ids=["1.1", "1.2"], fail_ids=[])
        report = MarkdownReportGenerator(r).admin_report()
        assert "No failed controls" in report

    def test_contains_audit_procedure(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).admin_report()
        assert "Audit Procedure" in report


class TestFullReport:

    def test_contains_both_sections(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).full_report()
        # Executive sections
        assert "Executive Summary" in report
        assert "Compliance by Section" in report
        # Admin sections
        assert "Detailed Findings & Remediation" in report

    def test_not_duplicated_header(self):
        r = _make_run_result()
        report = MarkdownReportGenerator(r).full_report()
        # Header should appear only once
        assert report.count("# CIS Test Benchmark") == 1


# ---------------------------------------------------------------------------
# YAML metadata loading integration test
# ---------------------------------------------------------------------------

class TestYAMLMetadataLoading:
    """Verify that Controls are enriched from the YAML benchmark file."""

    def test_controls_have_remediation(self):
        from openwatcher.modules.panos.cis_benchmark import CISPANOSBenchmark
        module = CISPANOSBenchmark()
        # Pick a control that definitely has remediation in the YAML
        ctrl = module.controls.get("1.1.1.1")
        if ctrl is None:
            pytest.skip("Control 1.1.1.1 not found")
        assert ctrl.remediation, "remediation should be populated from YAML"

    def test_controls_have_rationale(self):
        from openwatcher.modules.panos.cis_benchmark import CISPANOSBenchmark
        module = CISPANOSBenchmark()
        ctrl = module.controls.get("1.1.1.1")
        if ctrl is None:
            pytest.skip("Control 1.1.1.1 not found")
        assert ctrl.rationale, "rationale should be populated from YAML"

    def test_controls_have_section_and_subsection(self):
        from openwatcher.modules.panos.cis_benchmark import CISPANOSBenchmark
        module = CISPANOSBenchmark()
        ctrl = module.controls.get("1.1.1.1")
        if ctrl is None:
            pytest.skip("Control 1.1.1.1 not found")
        assert ctrl.section == "Device Setup"
        assert ctrl.subsection == "General Settings"

    def test_controls_have_level_from_yaml(self):
        from openwatcher.modules.panos.cis_benchmark import CISPANOSBenchmark
        module = CISPANOSBenchmark()
        ctrl = module.controls.get("1.1.1.2")  # Level 2 in CIS
        if ctrl is None:
            pytest.skip("Control 1.1.1.2 not found")
        assert ctrl.level == "Level 2"

    def test_controls_have_assessment_status(self):
        from openwatcher.modules.panos.cis_benchmark import CISPANOSBenchmark
        module = CISPANOSBenchmark()
        ctrl = module.controls.get("1.2.1")  # Manual in CIS
        if ctrl is None:
            pytest.skip("Control 1.2.1 not found")
        assert ctrl.assessment_status == "Manual"


# ---------------------------------------------------------------------------
# Integration: run_with_results
# ---------------------------------------------------------------------------

class TestRunWithResults:

    def test_returns_benchmark_run_result(self):
        from openwatcher.modules.panos.cis_benchmark import CISPANOSBenchmark
        config_path = Path(__file__).parent / "fixtures" / "panos" / "sample-running-config.xml"
        if not config_path.exists():
            pytest.skip("sample config not available")
        module = CISPANOSBenchmark()
        result = module.run_with_results(config_path)
        assert isinstance(result, BenchmarkRunResult)
        assert result.total == 79
        assert result.passed + result.failed + result.errored + result.not_assessed == 79

    def test_result_has_findings_on_failures(self):
        from openwatcher.modules.panos.cis_benchmark import CISPANOSBenchmark
        config_path = Path(__file__).parent / "fixtures" / "panos" / "sample-running-config.xml"
        if not config_path.exists():
            pytest.skip("sample config not available")
        module = CISPANOSBenchmark()
        result = module.run_with_results(config_path)
        for cr in result.control_results:
            if cr.status == ControlStatus.FAIL:
                assert cr.finding is not None
            elif cr.status == ControlStatus.PASS:
                assert cr.finding is None

    def test_full_report_renders(self):
        """Smoke test: full report renders without error on real fixture."""
        from openwatcher.modules.panos.cis_benchmark import CISPANOSBenchmark
        config_path = Path(__file__).parent / "fixtures" / "panos" / "sample-running-config.xml"
        if not config_path.exists():
            pytest.skip("sample config not available")
        module = CISPANOSBenchmark()
        result = module.run_with_results(config_path)
        report = MarkdownReportGenerator(result).full_report()
        assert len(report) > 1000  # should be a substantial document
        assert "Executive Summary" in report
        assert "Detailed Findings" in report
