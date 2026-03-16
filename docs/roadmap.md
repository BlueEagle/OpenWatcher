# Roadmap

## Phase 1 — Foundation & Initial Modules

**Goal:** A working CLI that can run deterministic security checks against a target and produce a structured report, with optional LLM triage.

- Project scaffold: package structure, pyproject.toml, Makefile, CI baseline
- Core data model: `Finding`, `Severity`, `RunResult`
- State store: SQLite schema, read/write helpers
- Agent runtime: single-agent lifecycle (load config → run modules → store → report)
- CLI entrypoint: `openwatcher run --target <host|dir> --config <yaml>`
- Ollama integration: basic prompt/response cycle, graceful degradation
- **Initial modules:**
  - Open port scanner (TCP connect, configurable port list)
  - TLS/certificate expiry checker
  - Exposed credentials scanner (env files, config files, dotfiles)
  - Stale SSH key auditor
- YAML config schema for module selection and target definition
- Docker image with Ollama sidecar (docker-compose)
- Test coverage for all modules and the state store

---

## Phase 2 — Agent Runtime & Orchestration

**Goal:** Multiple agents can run concurrently across multiple targets, with a proper orchestration layer managing the lifecycle.

- Orchestrator: parallel agent execution, result aggregation
- Agent scheduling: cron-style recurring runs
- Delta reporting: surface only changed/new findings since last run
- Finding lifecycle: `new → acknowledged → resolved`
- More modules:
  - Package vulnerability audit (pip, npm, cargo)
  - Cloud config drift (AWS/GCP/Azure policy checks — optional, air-gap safe)
  - DNS/subdomain enumeration
  - Exposed admin interfaces (common paths, default credentials check)
- LLM layer improvements: multi-finding correlation, suggested remediation steps
- Structured output: JSON and Markdown report formats

---

## Phase 3 — Dashboard & Visibility

**Goal:** A lightweight web UI for reviewing findings, tracking posture over time, and managing agent configuration.

- Embedded web server (FastAPI or similar, stdlib only if possible)
- Dashboard: current posture score, findings by severity, trend over time
- Finding detail view with LLM commentary
- Config editor: manage targets and modules through UI
- API: expose findings and run history as JSON for external consumers
- Auth: optional local auth for the dashboard (single user, token-based)

---

## Phase 4 — Ecosystem & Long-term Evolution

**Goal:** OpenWatcher becomes a platform others can extend and integrate with.

- Plugin SDK: documented interface for third-party modules
- Go/Rust agents: performance-critical modules implemented outside Python
- Threat intel integration: MISP, OTX, or local feed ingestion
- Notification hooks: webhook, email, Slack (self-hosted)
- Multi-node support: aggregate findings from remote OpenWatcher instances
- Community module registry: index of vetted third-party modules
- SBOM / supply chain visibility module
