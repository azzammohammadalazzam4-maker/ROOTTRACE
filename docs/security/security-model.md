# Security model

## Defaults

- The HTTP server listens on `127.0.0.1` only.
- No account, telemetry or mandatory network access.
- Host command execution is disabled.
- Network during tests is disabled by policy.
- AI is disabled.
- Secret-named files are listed but their contents are not read.

## Trust boundaries

| Input | Treatment |
| --- | --- |
| Project source | Untrusted data; parsed, never executed during scanning. |
| Project commands | Refused unless host execution is enabled and the user approves. |
| Logs and traces | Untrusted text; parsed and redacted. |
| AI output | Untrusted hypothesis; never applied automatically. |
| Repair patches | Applied only with `APPLY` and a backup. |
| Remote AI endpoint | Requires explicit consent and a user-supplied key. |

## Path safety

All project-relative paths pass through `resolveInside()` or an equivalent check. Repairs refuse paths containing `..`, paths that escape the project root, and stale edits whose source line no longer matches.

## Secrets

- `.env`, key files and similar names are marked secret and skipped.
- Stored logs are checked for credential-like values.
- AI prompts are redacted before transmission.
- The AI key is stored only in the local SQLite database, is never returned by the API, and is excluded from audit details.
- The key is stored **unencrypted**. Its confidentiality depends on your OS user account and on the drive not being shared. Anyone who can read `data\roottrace.db` can read the key, so treat a shared or lost drive as a key compromise and rotate it.
- The security audit reports `ai-key-hygiene` as failed if the key appears in an audit record, and states the at-rest situation explicitly whenever a key is stored.

## Execution

`server/run.mjs` blocks destructive patterns, applies a timeout, captures bounded output and records a session. It explicitly documents that this is not an OS sandbox. Do not enable host execution for untrusted projects.

## Reporting a problem

Use `roottrace doctor` to run the local self-audit. The audit reports `pass`, `warn` or `fail` with evidence paths; it does not invent a pass when a check cannot be proven.
