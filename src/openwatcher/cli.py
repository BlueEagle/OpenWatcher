"""OpenWatcher command-line interface.

Entry point for the `openwatcher` executable installed by pip.

Usage::

    # Auto-generates <target-stem>_<module>_report.md in the current directory
    openwatcher run --module panos.cis_benchmark --target running-config.xml

    # Write to a specific file
    openwatcher run --module panos.cis_benchmark --target running-config.xml \\
        --format executive --output exec-report.md

    # Print to stdout instead of writing a file
    openwatcher run --module panos.cis_benchmark --target running-config.xml \\
        --output none

Modules are identified by dotted name (e.g. ``panos.cis_benchmark``).  When a
module ships an example script the CLI delegates to the module's native runner
so all checks and report logic stay in one place.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path


# ---------------------------------------------------------------------------
# Module registry
# ---------------------------------------------------------------------------
# Maps dotted module IDs to a callable that accepts (target: Path, args) and
# returns an exit code.  Add new modules here as they are implemented.

def _run_panos_cis_benchmark(target: Path, args: argparse.Namespace) -> int:
    from openwatcher.modules.panos.cis_benchmark import CISPANOSBenchmark
    from openwatcher.reporting.markdown import MarkdownReportGenerator

    module = CISPANOSBenchmark()
    result = module.run_with_results(target)
    gen = MarkdownReportGenerator(result)

    fmt = getattr(args, "format", "full")
    if fmt == "executive":
        report = gen.executive_report()
    elif fmt == "admin":
        report = gen.admin_report()
    else:
        report = gen.full_report()

    output_path: Path | None = getattr(args, "_resolved_output", None)
    if output_path is None:
        # stdout
        print(report)
    else:
        output_path.write_text(report, encoding="utf-8")
        passed = sum(1 for cr in result.control_results if cr.status.value == "pass")
        failed = sum(1 for cr in result.control_results if cr.status.value == "fail")
        total = len(result.control_results)
        print(
            f"Report written to {output_path}  "
            f"({passed} passed, {failed} failed out of {total} checks)",
            file=sys.stderr,
        )

    failed_count = sum(1 for cr in result.control_results if cr.status.value == "fail")
    return 1 if failed_count else 0


_MODULES: dict[str, callable] = {
    "panos.cis_benchmark": _run_panos_cis_benchmark,
}


# ---------------------------------------------------------------------------
# CLI definition
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="openwatcher",
        description="Open-source, modular security assessment framework.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    # ── run ──────────────────────────────────────────────────────────────────
    run_parser = sub.add_parser(
        "run",
        help="Run an assessment module against a target.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Run an assessment module against a target.",
        epilog=f"""\
available modules:
  {chr(10).join(f"  {m}" for m in sorted(_MODULES))}

examples:
  # auto-generates running-config_panos_cis_benchmark_report.md in cwd
  openwatcher run --module panos.cis_benchmark --target running-config.xml

  # write to a specific file
  openwatcher run --module panos.cis_benchmark --target running-config.xml \\
      --format executive --output exec-report.md

  # print to stdout instead of writing a file
  openwatcher run --module panos.cis_benchmark --target running-config.xml \\
      --output none
""",
    )
    run_parser.add_argument(
        "--module", "-m",
        required=True,
        metavar="MODULE",
        help="Dotted module ID to run (e.g. panos.cis_benchmark).",
    )
    run_parser.add_argument(
        "--target", "-t",
        required=True,
        type=Path,
        metavar="PATH",
        help="Path to the resource to assess (config export, directory, etc.).",
    )
    run_parser.add_argument(
        "--format", "-f",
        choices=["executive", "admin", "full"],
        default="full",
        dest="format",
        help=(
            "Report format: 'executive' (compliance summary), "
            "'admin' (remediation focus), 'full' (both). Default: full."
        ),
    )
    run_parser.add_argument(
        "--output", "-o",
        default=None,
        metavar="FILE|none",
        help=(
            "Where to write the Markdown report. "
            "Omit to auto-generate a filename based on the target and module. "
            "Pass 'none' to print to stdout instead."
        ),
    )

    # ── modules ──────────────────────────────────────────────────────────────
    sub.add_parser(
        "modules",
        help="List available assessment modules.",
    )

    return parser


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        sys.exit(0)

    if args.command == "modules":
        print("Available modules:")
        for name in sorted(_MODULES):
            print(f"  {name}")
        sys.exit(0)

    if args.command == "run":
        module_id: str = args.module
        if module_id not in _MODULES:
            known = ", ".join(sorted(_MODULES))
            print(
                f"Error: unknown module '{module_id}'. Known modules: {known}",
                file=sys.stderr,
            )
            sys.exit(1)

        target: Path = args.target
        if not target.exists():
            print(f"Error: target not found: {target}", file=sys.stderr)
            sys.exit(1)

        # Resolve output path:
        #   --output none  → stdout (None)
        #   --output <path> → that path
        #   omitted         → auto-generate from target stem + module id
        raw_output: str | None = args.output
        if raw_output is None:
            slug = module_id.replace(".", "_")
            args._resolved_output = Path(f"{target.stem}_{slug}_report.md")
        elif raw_output.lower() == "none":
            args._resolved_output = None
        else:
            args._resolved_output = Path(raw_output)

        sys.exit(_MODULES[module_id](target, args))


if __name__ == "__main__":
    main()
