# OpenWatcher — Claude Code Instructions

## Project

OpenWatcher is an open-source, modular, agent-based framework for universal security oversight and hygiene. MIT licensed. Python primary.

GitHub org: github.com/OpenWatcher

## Architecture

Four fused capabilities:

- Attack Surface Management (ASM) — asset discovery, port/service enumeration, shadow IT detection
- Security Posture Management — benchmark assessment against CIS, NIST 800-53, STIGs, cloud best practices
- Cyber Hygiene Enforcement — patching, credential rotation, stale account removal, AV check-in monitoring, config drift
- Continuous Risk Prioritization — LLM-powered dynamic scoring (exploitability, asset criticality, business impact)

Core principles:

- Agent-based: lightweight agents run locally on targets, support offline/air-gapped operation
- LLM-powered: local/private LLMs via Ollama for log analysis, remediation generation, risk scoring
- Modular: independent modules plug into agent runtime, community-contributable
- Regulated environment native: no mandatory cloud calls, audit logging, bundled models

## Tech Stack

- Python >=3.11 (primary)
- Go/Rust for performance-critical agents (future)
- LLM: Ollama, llama.cpp, Hugging Face (local only)
- Data: YAML/JSON configs, SQLite for state
- Deployment: Docker + bare-metal scripts
- Testing: pytest

## Project Layout

```
src/openwatcher/
├── modules/      # Assessment modules (hygiene, benchmarks, ASM, etc.)
├── agent/        # Agent runtime (module loader, scheduler, config)
├── llm/          # LLM integration layer (Ollama API, prompt templates)
tests/
docs/
```

## Current Phase

Phase 1 — Initial module development. Building first 3-5 proof-of-concept modules.

## Code Style

- Type hints on all function signatures
- Docstrings on public functions (Google style)
- No third-party deps without explicit approval
- Modules must conform to the module interface contract (TBD — input/output JSON schema)
- Tests for all non-trivial logic

## Commit Style

- Conventional commits: `feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`
- Short imperative subject line
- Body if the change needs explanation

## What NOT to Do

- No cloud API calls from agents (offline-first)
- No hardcoded credentials or secrets
- No heavy frameworks — keep dependencies minimal
- No auto-executing LLM-generated remediation without human confirmation
