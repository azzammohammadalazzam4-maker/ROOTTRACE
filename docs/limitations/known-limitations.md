# Known limitations

ROOTTRACE is usable today, but the following items are not complete and must not be described as working.

## Desktop shell

- The Tauri shell in `apps/desktop/src-tauri` is implemented: `lib.rs` spawns the bundled Node server on `127.0.0.1:4319` with `ROOTTRACE_HOME` pointing at the app data directory, keeps the child handle in managed state, and kills it on `RunEvent::Exit`. `tauri.conf.json` and `capabilities/default.json` are present.
- It has **not been compiled or run on this machine**. Windows Application Control rejects every freshly built unsigned binary, including Cargo build scripts, with `os error 4551`. This is a machine policy, not a code defect.
- Because of the same policy, `npm run build:cli` produces a working `bin/roottrace.exe`, but this machine refuses to execute it. That is why `START.bat` uses the bundled `runtime\node.exe` as its primary path: the Node binary is signed and always permitted.
- A native `.msi`/NSIS installer is therefore not produced here. Build on a machine whose policy allows unsigned local builds.
- The desktop experience you get today is the React UI served locally by `START.bat`.

## Analysis depth

- Parsing is syntax-level and rule-based. Tree-sitter, the TypeScript Compiler API and the Python AST are not integrated.
- There is no full type checker, so type mismatches and null-reference analysis are limited to explicit patterns.
- Confidence values are evidence ranks, not calibrated probabilities. No calibration dataset or benchmark suite is included.
- Cross-service distributed tracing is limited to imported OpenTelemetry JSON; no collector or SDK is bundled.

## Execution isolation

- Command execution runs on the host with the current user account. There is no Docker, job object, container or OS sandbox.
- Network isolation during tests is a policy flag, not an enforced firewall.
- Repair verification uses a temporary copy and a re-scan, not necessarily the project's full test suite.

## Languages

Detection covers JavaScript, TypeScript, Python, Rust, Java, C#, Go, Ruby, PHP, HTML, CSS, JSON, YAML, SQL and Shell. Deep semantic analysis is only available for the subset handled by the rule engine.

## Other

- No automatic dependency installation is performed.
- The UI and CLI are English/Arabic only.
- No installer, auto-update or crash reporting.
- No guarantee of correctness for arbitrary project sizes; large projects may be truncated by configured limits.
