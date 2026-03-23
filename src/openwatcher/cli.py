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
# Interactive prompt helpers  (defined after _MODULES so they can reference it)
# ---------------------------------------------------------------------------

def _prompt_module() -> str:
    """Interactively prompt the user to choose a module from the registry."""
    print("\nNo module specified. Please select the assessment module to run.")
    names = sorted(_MODULES)
    print("\nAvailable modules:")
    for i, name in enumerate(names, 1):
        print(f"  [{i}] {name}")
    print()
    while True:
        raw = input("Select a module (number or name): ").strip()
        if not raw:
            continue
        # Accept a numeric shortcut
        if raw.isdigit():
            idx = int(raw) - 1
            if 0 <= idx < len(names):
                return names[idx]
            print(f"  Please enter a number between 1 and {len(names)}.")
            continue
        if raw in _MODULES:
            return raw
        print(f"  Unknown module '{raw}'. Valid choices: {', '.join(names)}")


def _prompt_target() -> Path:
    """Interactively prompt the user for a target file path."""
    print("\nNo target specified. Please provide the path to the config file to assess.")
    cwd = Path.cwd()
    print(f"Current directory: {cwd}")
    print("(Tab completion is available for file paths.)")

    # Enable readline tab-completion for file paths if available.
    _old_completer = None
    try:
        import glob
        import readline

        def _file_completer(text: str, state: int) -> str | None:
            expanded = str(Path(text).expanduser()) if text else ""
            matches = sorted(glob.glob(expanded + "*"))
            matches = [m + "/" if Path(m).is_dir() else m for m in matches]
            try:
                return matches[state]
            except IndexError:
                return None

        _old_completer = readline.get_completer()
        readline.set_completer(_file_completer)
        readline.set_completer_delims(" \t\n;")
        # libedit (macOS) uses a different binding syntax than GNU readline.
        _rl_doc = getattr(readline, "__doc__", "") or ""
        if "libedit" in _rl_doc:
            readline.parse_and_bind("bind ^I rl_complete")
        else:
            readline.parse_and_bind("tab: complete")
    except ImportError:
        pass  # readline unavailable; continue without completion

    try:
        while True:
            raw = input("Target file path: ").strip()
            if not raw:
                continue
            path = Path(raw).expanduser()
            if not path.is_absolute():
                path = cwd / path
            if path.exists():
                return path
            print(f"  File not found: {path}")
    finally:
        # Restore the previous completer so subsequent prompts are unaffected.
        try:
            import readline
            readline.set_completer(_old_completer)
        except (ImportError, NameError):
            pass


# ---------------------------------------------------------------------------
# Shell completion script generators
# ---------------------------------------------------------------------------

def _completion_zsh() -> str:
    modules = " ".join(sorted(_MODULES))
    return f"""\
# OpenWatcher zsh completion
# Generated by: openwatcher completion zsh
#
# To install, add this line to ~/.zshrc:
#   eval "$(openwatcher completion zsh)"

_openwatcher() {{
    local curcontext="$curcontext" state line
    typeset -A opt_args

    _arguments -C \\
        '1: :->command' \\
        '*:: :->args'

    case $state in
        command)
            _values 'command' \\
                'run[Run an assessment module against a target]' \\
                'modules[List available assessment modules]' \\
                'completion[Print shell completion script]'
            ;;
        args)
            case $line[1] in
                run)
                    _arguments \\
                        {{-m,--module}}'[Module to run]:module:({modules})' \\
                        {{-t,--target}}'[Target file to assess]:file:_files' \\
                        {{-f,--format}}'[Report format]:format:(executive admin full)' \\
                        {{-o,--output}}'[Output file (or "none" for stdout)]:file:_files'
                    ;;
                completion)
                    _values 'shell' 'bash' 'zsh'
                    ;;
            esac
            ;;
    esac
}}

compdef _openwatcher openwatcher
"""


def _completion_bash() -> str:
    modules = " ".join(sorted(_MODULES))
    return f"""\
# OpenWatcher bash completion
# Generated by: openwatcher completion bash
#
# To install, add this line to ~/.bashrc or ~/.bash_profile:
#   eval "$(openwatcher completion bash)"

_openwatcher_completions() {{
    local cur prev
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"

    if [ "${{COMP_CWORD}}" -eq 1 ]; then
        COMPREPLY=($(compgen -W "run modules completion" -- "$cur"))
        return
    fi

    case "${{COMP_WORDS[1]}}" in
        run)
            case "$prev" in
                --module|-m)
                    COMPREPLY=($(compgen -W "{modules}" -- "$cur"))
                    return ;;
                --target|-t|--output|-o)
                    COMPREPLY=($(compgen -f -- "$cur"))
                    return ;;
                --format|-f)
                    COMPREPLY=($(compgen -W "executive admin full" -- "$cur"))
                    return ;;
            esac
            COMPREPLY=($(compgen -W "--module -m --target -t --format -f --output -o" -- "$cur"))
            ;;
        completion)
            COMPREPLY=($(compgen -W "bash zsh" -- "$cur"))
            ;;
    esac
}}

complete -F _openwatcher_completions openwatcher
"""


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
        default=None,
        metavar="MODULE",
        help="Dotted module ID to run (e.g. panos.cis_benchmark). Prompted if omitted.",
    )
    run_parser.add_argument(
        "--target", "-t",
        default=None,
        type=Path,
        metavar="PATH",
        help="Path to the resource to assess (config export, directory, etc.). Prompted if omitted.",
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

    # ── completion ───────────────────────────────────────────────────────────
    completion_parser = sub.add_parser(
        "completion",
        help="Print a shell completion script to stdout.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Print a shell completion script to stdout.",
        epilog="""\
examples:
  # zsh  — add to ~/.zshrc
  eval "$(openwatcher completion zsh)"

  # bash — add to ~/.bashrc
  eval "$(openwatcher completion bash)"
""",
    )
    completion_parser.add_argument(
        "shell",
        nargs="?",
        choices=["bash", "zsh"],
        default=None,
        help="Shell type. Auto-detected from $SHELL if omitted.",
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

    if args.command == "completion":
        import os
        shell = args.shell
        if shell is None:
            shell_env = os.environ.get("SHELL", "")
            if "zsh" in shell_env:
                shell = "zsh"
            elif "bash" in shell_env:
                shell = "bash"
            else:
                print(
                    "Error: could not detect shell from $SHELL. "
                    "Pass 'bash' or 'zsh' explicitly.",
                    file=sys.stderr,
                )
                sys.exit(1)
        if shell == "zsh":
            print(_completion_zsh(), end="")
        else:
            print(_completion_bash(), end="")
        sys.exit(0)

    if args.command == "run":
        # ── Module ───────────────────────────────────────────────────────────
        module_id: str | None = args.module
        if module_id is None:
            try:
                module_id = _prompt_module()
            except (KeyboardInterrupt, EOFError):
                print()
                sys.exit(0)
        elif module_id not in _MODULES:
            known = ", ".join(sorted(_MODULES))
            print(
                f"Error: unknown module '{module_id}'. Known modules: {known}",
                file=sys.stderr,
            )
            sys.exit(1)

        # ── Target ───────────────────────────────────────────────────────────
        target: Path | None = args.target
        if target is None:
            try:
                target = _prompt_target()
            except (KeyboardInterrupt, EOFError):
                print()
                sys.exit(0)
        elif not target.exists():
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
