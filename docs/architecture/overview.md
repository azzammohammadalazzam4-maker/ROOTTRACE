# Architecture overview

ROOTTRACE is split into four layers that communicate through explicit interfaces.

## 1. Analysis core (`core/`, Rust -> WebAssembly)

The pure analysis core contains:

- `scanner.rs`: filesystem walk, ignore rules, language detection, project inventory.
- `parser.rs`: syntax-level extraction for JavaScript, TypeScript, Python, Rust, Java, C# and Go.
- `graph.rs`: dependency graph nodes/edges, traversal, cycles, impact analysis.
- `analysis.rs`: rule-based findings with file, line, column, evidence and confidence.
- `rcca.rs`: Root Cause Correlation Algorithm (evidence ranking, not probability).
- `model.rs`: shared serialisable types.

It is compiled with the `portable` feature and executed by the Node server through `runtime/rt-wasm.wasm`. The native Rust build adds SQLite, process execution, reports and verification.

## 2. Local server (`server/`, Node.js)

The server binds to `127.0.0.1` only and exposes a small JSON API:

- project import/scan and file inventory;
- findings, graph queries and impact analysis;
- RCCA hypotheses;
- log and OpenTelemetry JSON ingestion;
- Git history import;
- deterministic repair proposal, verification, apply and rollback;
- report generation (HTML, Markdown, JSON, SARIF);
- settings, security self-audit and optional AI.

Persistence uses SQLite through `node:sqlite`. Every operation writes an audit record where relevant.

## 3. Web interface (`apps/web/`, React + Vite)

A local single-page application with pages for Overview, Projects, Scan, Findings, Graph, Root Cause, Logs, Traces, Repairs, Testing, Reports, History and Settings. English and Arabic are supported with correct LTR/RTL layout, plus dark and light themes.

The production build is committed under `apps/web/dist` so the portable drive does not need a build toolchain.

## 4. Launchers

- `START.bat` and `roottrace.cmd` use `runtime/node.exe`.
- `portable.txt` makes `defaultDataDir()` resolve to `D:\ROOTTRACE\data`.
- No state is written to `%LOCALAPPDATA%` in portable mode.

## Data flow

```text
folder -> scanner -> parser -> graph + findings -> RCCA
                                      |             |
                                      v             v
                                  SQLite  <---- repairs/verification/reports
                                      |
                                      v
                                 local HTTP API -> React UI
```

## Trust boundaries

- Project files are untrusted input. They are parsed as data, never executed during scanning.
- Command execution is opt-in and never silently enabled.
- AI output is an untrusted hypothesis. It is never applied automatically.
- Repairs are applied only with an explicit `APPLY` confirmation and a backup.
