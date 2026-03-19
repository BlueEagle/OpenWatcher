"""Markdown report generator for benchmark assessment results.

Produces professional, auditor- and admin-friendly reports from
BenchmarkRunResult data. Two personas are supported:

- **Executive/Auditor**: compliance-focused summary with per-control
  pass/fail tables organized by CIS section.
- **Firewall Admin**: detailed finding cards with evidence, remediation
  instructions, and audit procedures for every failed control.
"""
from __future__ import annotations

from openwatcher.core.models import BenchmarkRunResult, ControlResult
from openwatcher.core.severity import ControlStatus, Severity

# Status icons for markdown rendering
_PASS = "PASS"
_FAIL = "FAIL"
_ERROR = "ERROR"
_NA = "N/A"

_SEVERITY_LABELS = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFO: "Info",
}


def _status_icon(cr: ControlResult) -> str:
    if cr.status == ControlStatus.PASS:
        return _PASS
    if cr.status == ControlStatus.FAIL:
        return _FAIL
    if cr.status == ControlStatus.ERROR:
        return _ERROR
    return _NA


def _severity_label(cr: ControlResult) -> str:
    if cr.finding:
        return _SEVERITY_LABELS.get(cr.finding.severity, "—")
    return "—"


def _level_short(level: str) -> str:
    """Shorten 'Level 1' -> 'L1', 'Level 2' -> 'L2'."""
    if level == "Level 1":
        return "L1"
    if level == "Level 2":
        return "L2"
    return level


class MarkdownReportGenerator:
    """Generates markdown reports from BenchmarkRunResult data."""

    def __init__(self, result: BenchmarkRunResult):
        self._r = result

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def executive_report(self) -> str:
        """Generate executive/auditor report — compliance-focused."""
        parts = [
            self._header(),
            self._executive_summary(),
            self._severity_table(),
            self._section_compliance_table(),
            self._section_details(),
        ]
        return "\n".join(parts)

    def admin_report(self) -> str:
        """Generate firewall admin report — remediation-focused."""
        parts = [
            self._header(),
            self._admin_summary(),
            self._remediation_details(),
        ]
        return "\n".join(parts)

    def full_report(self) -> str:
        """Generate combined report with both executive and admin sections."""
        parts = [
            self._header(),
            self._executive_summary(),
            self._severity_table(),
            self._section_compliance_table(),
            self._section_details(),
            self._remediation_details(),
        ]
        return "\n".join(parts)

    # ------------------------------------------------------------------
    # Report sections
    # ------------------------------------------------------------------

    def _header(self) -> str:
        r = self._r
        ts = r.started_at.strftime("%Y-%m-%d %H:%M:%S UTC")
        target_name = r.target.rsplit("/", 1)[-1] if "/" in r.target else r.target
        lines = [
            f"# {r.benchmark.name} — Assessment Report",
            "",
            f"| | |",
            f"|---|---|",
            f"| **Benchmark** | {r.benchmark.name} v{r.benchmark.version} |",
            f"| **Framework** | {r.benchmark.framework.value} |",
            f"| **Target** | `{target_name}` |",
            f"| **Date** | {ts} |",
            f"| **Source** | {r.benchmark.source_url} |",
            "",
            "---",
            "",
        ]
        return "\n".join(lines)

    def _executive_summary(self) -> str:
        r = self._r
        lines = [
            "## Executive Summary",
            "",
            "| Metric | Value |",
            "|--------|-------|",
            f"| Total Controls | {r.total} |",
            f"| Passed | {r.passed} |",
            f"| Failed | {r.failed} |",
            f"| Errors | {r.errored} |",
            f"| Not Assessed (Manual) | {r.not_assessed} |",
            f"| **Compliance Rate** | **{r.pass_rate:.1f}%** |",
            "",
        ]
        return "\n".join(lines)

    def _admin_summary(self) -> str:
        r = self._r
        lines = [
            "## Assessment Summary",
            "",
            f"**{r.failed}** controls failed out of **{r.total}** "
            f"(**{r.pass_rate:.1f}%** compliance rate).",
            "",
            f"This report contains detailed remediation instructions for each "
            f"failed control. Follow the steps below to bring the firewall into "
            f"compliance.",
            "",
        ]
        return "\n".join(lines)

    def _severity_table(self) -> str:
        failed_by_sev = self._r.failed_by_severity()
        lines = [
            "### Findings by Severity",
            "",
            "| Severity | Count |",
            "|----------|-------|",
        ]
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            count = len(failed_by_sev.get(sev, []))
            lines.append(f"| {_SEVERITY_LABELS[sev]} | {count} |")
        lines.append("")
        return "\n".join(lines)

    def _section_compliance_table(self) -> str:
        sections = self._r.by_section()
        lines = [
            "### Compliance by Section",
            "",
            "| # | Section | Passed | Failed | Compliance |",
            "|---|---------|--------|--------|------------|",
        ]
        for i, (section_name, results) in enumerate(sections.items(), 1):
            passed = sum(1 for cr in results if cr.status == ControlStatus.PASS)
            failed = sum(1 for cr in results if cr.status == ControlStatus.FAIL)
            total = passed + failed
            rate = (passed / total * 100) if total > 0 else 0
            lines.append(
                f"| {i} | {section_name} | {passed} | {failed} | {rate:.0f}% |"
            )
        lines.append("")
        return "\n".join(lines)

    def _section_details(self) -> str:
        """Per-section control tables showing every control's pass/fail status."""
        sections = self._r.by_section()
        parts = [
            "---",
            "",
            "## Assessment Results by Section",
            "",
        ]

        for section_name, results in sections.items():
            parts.append(f"### {section_name}")
            parts.append("")

            # Group by subsection
            subsections: dict[str, list[ControlResult]] = {}
            for cr in results:
                sub = cr.control.subsection or "General"
                subsections.setdefault(sub, []).append(cr)

            for sub_name, sub_results in subsections.items():
                if sub_name != "General" or len(subsections) > 1:
                    parts.append(f"#### {sub_name}")
                    parts.append("")

                parts.append("| Control | Title | Level | Status | Severity |")
                parts.append("|---------|-------|-------|--------|----------|")

                for cr in sub_results:
                    ctrl = cr.control
                    status = _status_icon(cr)
                    sev = _severity_label(cr)
                    level = _level_short(ctrl.level)
                    parts.append(
                        f"| {ctrl.id} | {ctrl.title} | {level} | {status} | {sev} |"
                    )
                parts.append("")

        return "\n".join(parts)

    def _remediation_details(self) -> str:
        """Detailed finding cards for every failed control, organized by section."""
        sections = self._r.by_section()
        failed_exists = any(
            cr.status == ControlStatus.FAIL
            for results in sections.values()
            for cr in results
        )
        if not failed_exists:
            return "\n".join([
                "---",
                "",
                "## Detailed Findings & Remediation",
                "",
                "No failed controls found. All assessed controls are compliant.",
                "",
            ])

        parts = [
            "---",
            "",
            "## Detailed Findings & Remediation",
            "",
            "The following controls require attention. Each card includes the "
            "evidence found in the configuration and step-by-step remediation "
            "instructions.",
            "",
        ]

        for section_name, results in sections.items():
            failed_in_section = [cr for cr in results if cr.status == ControlStatus.FAIL]
            if not failed_in_section:
                continue

            parts.append(f"### {section_name}")
            parts.append("")

            for cr in failed_in_section:
                ctrl = cr.control
                finding = cr.finding
                assert finding is not None

                sev = _SEVERITY_LABELS.get(finding.severity, "Medium")
                level = ctrl.level or "Level 1"
                subsection = f" > {ctrl.subsection}" if ctrl.subsection else ""

                parts.append(f"#### {ctrl.id} — {ctrl.title}")
                parts.append("")
                parts.append(f"| | |")
                parts.append(f"|---|---|")
                parts.append(f"| **Control ID** | {ctrl.id} |")
                parts.append(f"| **Status** | FAIL |")
                parts.append(f"| **Severity** | {sev} |")
                parts.append(f"| **Level** | {level} |")
                parts.append(f"| **Section** | {section_name}{subsection} |")
                parts.append(f"| **Assessment** | {ctrl.assessment_status or 'Automated'} |")
                parts.append("")

                if ctrl.description:
                    parts.append("**Description:**")
                    parts.append(f"{ctrl.description.strip()}")
                    parts.append("")

                if ctrl.rationale:
                    parts.append("**Rationale:**")
                    parts.append(f"{ctrl.rationale.strip()}")
                    parts.append("")

                if finding.evidence:
                    parts.append("**Evidence Found:**")
                    parts.append("```")
                    parts.append(finding.evidence.strip())
                    parts.append("```")
                    parts.append("")

                if finding.detail:
                    parts.append("**Detail:**")
                    parts.append(f"{finding.detail.strip()}")
                    parts.append("")

                if ctrl.remediation:
                    parts.append("**Remediation:**")
                    parts.append(f"{ctrl.remediation.strip()}")
                    parts.append("")

                if ctrl.audit:
                    parts.append("**Audit Procedure:**")
                    parts.append(f"{ctrl.audit.strip()}")
                    parts.append("")

                if ctrl.impact:
                    parts.append("**Impact:**")
                    parts.append(f"{ctrl.impact.strip()}")
                    parts.append("")

                if ctrl.default_value:
                    parts.append(f"**Default Value:** {ctrl.default_value.strip()}")
                    parts.append("")

                parts.append("---")
                parts.append("")

        return "\n".join(parts)
