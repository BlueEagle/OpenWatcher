# Architecture

## High-Level Component Map

```
┌─────────────────────────────────────────────────────────┐
│                      CLI / API                          │
│               openwatcher run [target]                  │
└───────────────────────┬─────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────┐
│                   Orchestrator (optional)                │
│   Coordinates multiple agents, manages run schedules,   │
│   aggregates findings across targets                     │
└───────────┬────────────────────────────┬────────────────┘
            │                            │
            ▼                            ▼
┌───────────────────┐        ┌───────────────────┐
│    Agent Runtime  │        │    Agent Runtime  │  ...
│  (agent package)  │        │  (agent package)  │
│                   │        │                   │
│  - Lifecycle mgmt │        │  - Lifecycle mgmt │
│  - State tracking │        │  - State tracking │
│  - Result routing │        │  - Result routing │
└────────┬──────────┘        └────────┬──────────┘
         │                            │
         ▼                            ▼
┌───────────────────┐        ┌───────────────────┐
│  Assessment       │        │  Assessment       │
│  Modules          │        │  Modules          │
│  (modules pkg)    │        │  (modules pkg)    │
│                   │        │                   │
│  - Port scanner   │        │  - TLS/cert check │
│  - Cred hygiene   │        │  - Pkg audit      │
│  - SSH key audit  │        │  - Config drift   │
└────────┬──────────┘        └────────┬──────────┘
         │                            │
         └──────────┬─────────────────┘
                    │  findings (structured)
                    ▼
┌─────────────────────────────────────────────────────────┐
│                     LLM Layer                           │
│                   (llm package)                         │
│                                                         │
│  - Sends findings to local Ollama instance              │
│  - Requests: triage ranking, plain-language summary,    │
│    cross-finding correlation, remediation suggestions   │
│  - Returns: prioritized findings + analyst commentary   │
└───────────────────────┬─────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────┐
│                    State Store                          │
│                  SQLite (local)                         │
│                                                         │
│  - Persists findings across runs                        │
│  - Tracks finding lifecycle (new / acknowledged / fixed)│
│  - Enables delta reporting (what changed since last run)│
└─────────────────────────────────────────────────────────┘
```

## Components

### CLI / API
Entry point for human or automated invocation. Phase 1 is CLI-only (`openwatcher run`). A REST API and web dashboard are planned for later phases.

### Orchestrator
Optional coordination layer. Not required for single-agent runs. When present, it manages which agents run against which targets, handles parallelism, and merges findings before passing them to the LLM layer.

### Agent Runtime (`src/openwatcher/agent/`)
Each agent wraps one or more modules. Responsible for:
- Loading module configuration from YAML
- Invoking modules and collecting raw findings
- Writing results to the state store
- Passing findings to the LLM layer if configured

### Assessment Modules (`src/openwatcher/modules/`)
Self-contained, deterministic checks. Each module:
- Accepts a target (host, directory, config file, etc.)
- Returns a list of structured findings (`severity`, `title`, `detail`, `evidence`)
- Has no dependency on the LLM layer — modules are pure checkers

### LLM Layer (`src/openwatcher/llm/`)
Thin adapter between the agent runtime and Ollama. Responsibilities:
- Serialize findings into a prompt
- Call the Ollama HTTP API
- Parse and return the model's analysis
- Gracefully degrade if Ollama is unavailable (return raw findings unmodified)

### State Store
SQLite database. One DB file per project/workspace. Stores:
- Raw findings per run
- Finding status transitions
- Run metadata (timestamp, targets, modules used)

## Data Flow

```
Target → Module → Raw Finding → Agent → State Store
                                      ↘
                                    LLM Layer → Prioritized Report → CLI Output
```
