# OpenWatcher

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**Open-source, modular, agent-based framework for security oversight and hygiene.**

OpenWatcher continuously monitors your infrastructure, surfaces risk, and enforces security hygiene — without requiring cloud connectivity or commercial tooling.

---

## Core Concept

OpenWatcher combines four disciplines into a single, extensible framework:

- **Attack Surface Management (ASM)** — enumerate exposed services, ports, certificates, and external-facing assets
- **Security Posture Management** — assess configuration drift, policy violations, and compliance gaps over time
- **Hygiene Enforcement** — identify stale credentials, unpatched packages, weak configurations, and forgotten access
- **LLM Risk Prioritization** — route findings through a local language model to triage noise, correlate signals, and surface what matters most

The LLM layer never replaces deterministic checks. It augments them — acting as an analyst that reads raw findings and explains, ranks, and clusters risk in plain language.

---

## Quickstart

```bash
# Clone and install (installs the openwatcher executable)
git clone https://github.com/OpenWatcher/OpenWatcher.git
cd OpenWatcher
pip install -e ".[dev]"

# Run an assessment — prompts for module and target if not provided
openwatcher run

# Or pass everything directly
openwatcher run --module panos.cis_benchmark --target /path/to/running-config.xml

# Report is auto-generated as <target-stem>_<module>_report.md in cwd.
# Use --output to choose a path, or --output none to print to stdout.
```

### Shell completion (optional but recommended)

```bash
# zsh — add to ~/.zshrc
eval "$(openwatcher completion zsh)"

# bash — add to ~/.bashrc
eval "$(openwatcher completion bash)"
```

### Available commands

| Command | Description |
|---------|-------------|
| `openwatcher run` | Run an assessment module against a target |
| `openwatcher modules` | List all available assessment modules |
| `openwatcher completion [bash\|zsh]` | Print a shell completion script |

### `openwatcher run` options

| Flag | Default | Description |
|------|---------|-------------|
| `--module`, `-m` | prompted | Dotted module ID (e.g. `panos.cis_benchmark`) |
| `--target`, `-t` | prompted | Path to the resource to assess |
| `--format`, `-f` | `full` | Report format: `executive`, `admin`, or `full` |
| `--output`, `-o` | auto | Output file path, or `none` to print to stdout |

When `--module` or `--target` are omitted, the CLI will prompt interactively.
The module prompt lists all available modules by number. The target prompt
shows your current directory and supports **Tab completion** for file paths.

---

## Available Modules

| Module ID | Description | Benchmark |
|-----------|-------------|-----------|
| `panos.cis_benchmark` | PAN-OS firewall configuration assessment | CIS Palo Alto Firewall 11 v1.2.0 |

See [docs/modules/panos-cis-benchmark.md](docs/modules/panos-cis-benchmark.md) for full usage,
parser reference, and the standalone audit example script.

---

## Architecture Principles

| Principle | Description |
|---|---|
| **Agent-based** | Each capability is a self-contained agent. Agents can run independently or be orchestrated. |
| **Local LLM** | All AI inference runs locally via [Ollama](https://ollama.com). No data leaves your environment. |
| **Modular** | Assessment modules are drop-in. Add a new check by dropping a module into the right package. |
| **Air-gap ready** | No required outbound connectivity. Works in isolated networks with pre-pulled models and configs. |

---

## Phase 1 Status

- [x] Core module structure and agent runtime scaffolding
- [x] CLI entrypoint (`openwatcher run`) with interactive prompts and shell completion
- [x] PAN-OS CIS Benchmark module — 36+ checks across all 8 CIS sections, Markdown report output
- [ ] Additional assessment modules (open ports, TLS/cert expiry, stale SSH keys)
- [ ] Local Ollama integration for finding summarization and triage
- [ ] SQLite-backed state store for tracking findings across runs
- [ ] YAML-based configuration for module selection and targets
- [ ] Docker deployment target

---

## Tech Stack

| Layer | Technology |
|---|---|
| Primary language | Python ≥ 3.11 |
| Future expansion | Go, Rust (performance-critical agents) |
| LLM runtime | [Ollama](https://ollama.com) |
| Configuration | YAML / JSON |
| State storage | SQLite |
| Deployment | Docker / Docker Compose |
| Testing | pytest |

---

## Project Structure

```
openwatcher/
├── src/openwatcher/
│   ├── cli.py         # openwatcher executable entry point
│   ├── agent/         # Agent runtime and orchestration
│   ├── core/          # Data models and severity definitions
│   ├── llm/           # LLM integration layer (Ollama)
│   ├── modules/       # Assessment modules
│   │   └── panos/     # PAN-OS CIS Benchmark module
│   └── reporting/     # Report generators (Markdown)
├── benchmarks/        # Benchmark YAML definitions
├── examples/          # Standalone usage examples
├── docs/
│   ├── modules/       # Per-module documentation
│   ├── guides/        # How-to guides (config export, etc.)
│   ├── architecture.md
│   └── roadmap.md
├── tests/
└── pyproject.toml
```

---

## Contributing

OpenWatcher is in early development and contributions are welcome.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-module`)
3. Write tests alongside your code
4. Run `make lint test` before submitting
5. Open a pull request with a clear description of what your change does and why

For larger changes, open an issue first to discuss the approach.

---

## License

MIT — see [LICENSE](LICENSE).
