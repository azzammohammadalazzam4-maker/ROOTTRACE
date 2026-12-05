# ROOTTRACE

Local-first software diagnostics and root-cause analysis. ROOTTRACE reads a project on your machine, builds a dependency graph, runs static analysis, ranks evidence-based root-cause hypotheses, proposes deterministic repairs, verifies them on an isolated copy, and writes local reports.

No account, no telemetry, no mandatory cloud service. Optional AI can use a local Ollama/OpenAI-compatible endpoint or, only after explicit consent, a remote endpoint with a key you provide.

## Quick start on the USB drive

For a prepared portable bundle on `D:\ROOTTRACE`:

1. Open `D:\ROOTTRACE`.
2. Double-click `START.bat`.
3. The app opens at `http://127.0.0.1:4319`.

All state is stored in `D:\ROOTTRACE\data\roottrace.db`. A portable bundle can include `runtime\node.exe` so no system-wide Node installation is required; `portable.txt` tells the server to keep every database, backup and report on the drive.

`START.bat` prefers the bundled runtime and falls back to `bin\roottrace.exe` (if you built it) and then to a Node.js on `PATH`, so it keeps working if one of those is unavailable.

### Run from a source checkout

The public source repository does not include the bundled Node executable or generated local data. Install Node.js 22.5 or newer, then build the web UI and start the server:

```bat
npm --prefix apps/web install
npm --prefix apps/web run build
npm start
```

To prepare a portable folder from source, run `npm run build:portable`; it uses the local Node executable and includes it in the generated bundle. Generated runtime binaries, build metadata, and local data are intentionally excluded from Git.

The UI talks to the server over same-origin relative URLs, so a different port works without rebuilding:

```bat
D:\ROOTTRACE\START.bat serve --port 5000
```

## CLI

```text
roottrace scan <path> [--json]
roottrace analyze <path> [--json]
roottrace graph <path> [--json|--dot]
roottrace diagnose <path> [--json]
roottrace test <path> --command "<cmd>" --yes [--timeout 120]
roottrace findings <path>
roottrace report <path> [--format html|markdown|json|sarif]
roottrace projects
roottrace status [--json]
roottrace doctor [--project id]
roottrace ai status [--json]
roottrace ai test [--json]
roottrace ai ask "<text>" [--yes]
roottrace version
```

Examples:

```bat
D:\ROOTTRACE\roottrace.cmd scan D:\work\my-app
D:\ROOTTRACE\roottrace.cmd diagnose D:\work\my-app
D:\ROOTTRACE\roottrace.cmd graph D:\work\my-app --dot > graph.dot
D:\ROOTTRACE\roottrace.cmd test D:\work\my-app --command "npm test" --yes
```

`test` refuses destructive command patterns, applies a timeout, and records the session locally. It runs on the host with your user account; there is no OS sandbox.

### Native launcher

`cli/` builds a small dependency-free `roottrace.exe` that locates the install root and hands over to `bin/roottrace.mjs`:

```bat
npm run build:cli
```

It is optional. The Node runtime is the primary entry point, and the launcher only saves process-start overhead.

## Optional AI (bring your own key)

Settings -> AI assist. AI is off by default and every other feature works without it.

1. Enable **AI assist**.
2. Pick a **Provider preset** — Ollama or LM Studio for a local model, or OpenAI, OpenRouter, Groq, DeepSeek, Mistral or Together for a hosted one. Choosing a hosted preset fills the endpoint, sets a starting model and records your consent to send text off-machine. Pick **Custom endpoint** to type your own.
3. Paste your key and press **Save key**.
4. Press **Test connection**. It reports the real HTTP result and lists the models the endpoint offers; click one to use it.

The same thing from a terminal:

```bat
D:\ROOTTRACE\roottrace.cmd ai status
D:\ROOTTRACE\roottrace.cmd ai test
D:\ROOTTRACE\roottrace.cmd ai ask "why does the build fail?" --yes
```

How the key is treated:

- Stored only in the local SQLite database on this drive; never written to logs, reports or audit records. It is **not encrypted at rest**, so anyone who can read `data\roottrace.db` can read it — treat a shared or lost drive as a compromised key.
- Never returned by any API endpoint — responses carry `key_set: true/false` instead.
- Redacted from every error message and from model output before it is displayed.
- A loopback endpoint needs no key. A remote endpoint needs both the consent flag and a key, and `ai ask` refuses a remote endpoint without `--yes`.

### Verifying without a real key

`scripts/mock-ai-provider.mjs` speaks both dialects and enforces a bearer token, so you can prove the whole path works offline:

```bat
node scripts\mock-ai-provider.mjs --port 8899 --key sk-test-123456
```

Then set preset **Custom endpoint**, provider `OpenAI-compatible`, URL `http://127.0.0.1:8899/v1`, key `sk-test-123456`, and press **Test connection**.

## Tests

```bat
npm test
```

48 tests across six files:

- `tests/api.test.mjs` — boots the real server on an ephemeral port and drives the whole HTTP surface: scan, findings, graph, RCCA, dotted and nested settings persistence, provider presets, report download, 404/400 handling, and the guarantee that a stored AI key never appears in any response body.
- `tests/ai-provider.test.mjs` — starts a local mock provider that enforces a bearer token and proves the AI path over real HTTP: successful connection, model listing, both dialects (Ollama and OpenAI-compatible), wrong key, unreachable endpoint, timeout, and redaction.
- `tests/integration.test.mjs` — the deterministic pipeline end to end: scan, propose a repair, verify it on an isolated copy, refuse an unconfirmed apply, apply, roll back, and generate all four report formats.
- `tests/failures.test.mjs` — 11 fixture projects, each pinned to the exact rule ID that must fire.
- `tests/ai.test.mjs` — AI policy (loopback vs remote, consent, missing key), redaction, persistence.
- `tests/security.test.mjs` — destructive command blocking and path-traversal protection.

## Benchmarks

```bat
npm run benchmark
```

This runs every fixture in a fresh process and writes real timings and memory measurements to `benchmarks/latest.json`. It does not claim performance for arbitrary project sizes.

## Documentation

- `docs/architecture/overview.md`
- `docs/user_guide/getting-started.md`
- `docs/security/security-model.md`
- `docs/limitations/known-limitations.md`

## Project leadership

Project lead and developer: **Brother Mohammad Hossam Al-Azzam**.

## License

MIT. See `LICENSE`.
