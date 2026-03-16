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

## Architecture Principles

| Principle | Description |
|---|---|
| **Agent-based** | Each capability is a self-contained agent. Agents can run independently or be orchestrated. |
| **Local LLM** | All AI inference runs locally via [Ollama](https://ollama.com). No data leaves your environment. |
| **Modular** | Assessment modules are drop-in. Add a new check by dropping a module into the right package. |
| **Air-gap ready** | No required outbound connectivity. Works in isolated networks with pre-pulled models and configs. |

---

## Phase 1 Goals

- [ ] Core module structure and agent runtime scaffolding
- [ ] Initial assessment modules: open ports, TLS/cert expiry, exposed credentials in configs, stale SSH keys
- [ ] Local Ollama integration for finding summarization and triage
- [ ] SQLite-backed state store for tracking findings across runs
- [ ] CLI entrypoint (`openwatcher run`)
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
│   ├── agent/       # Agent runtime and orchestration
│   ├── llm/         # LLM integration layer (Ollama)
│   └── modules/     # Assessment modules (ASM, hygiene, posture)
├── docs/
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
