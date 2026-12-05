# Getting started

## Start the desktop UI

1. Open the ROOTTRACE folder on the USB drive.
2. Double-click `START.bat`.
3. Wait for the local server to start. The app opens at `http://127.0.0.1:4319`.

If port 4319 is already in use, the server selects the next free port. The UI expects the default port, so close the other process or start with `START.bat serve --port 4319`.

## Add and scan a project

1. Open **Projects**.
2. Choose **Add project** and select a local folder.
3. Confirm the scan. ROOTTRACE reads files locally and builds the inventory, graph and findings.

Scanning never writes to the project. It skips `.git`, `node_modules`, `target`, `dist`, `build`, virtual environments and secret-named files.

## Review results

- **Findings**: severity and category filters, evidence, source context and confidence.
- **Dependency graph**: zoom, pan, search, node selection and impact analysis.
- **Root cause**: ranked hypotheses with supporting and contradicting evidence.
- **Repairs**: deterministic patches with a diff, risk and side effects.
- **Testing**: approved command sessions and verification status.
- **Reports**: export HTML, Markdown, JSON or SARIF.
- **History**: scans, sessions and imported Git commits.

## Repairs

1. Open a finding and choose **Propose safe repair**.
2. Review the diff.
3. Choose **Verify on isolated copy**. ROOTTRACE copies the project to a temporary directory, applies the patch there and re-scans.
4. Apply only after reviewing the result. Type `APPLY` to confirm. A backup is written first.
5. Use **Roll back** to restore the backup.

## Optional AI

Open **Settings -> AI assist** and switch it on. Then:

- **Local**: pick the `Ollama (local)` or `LM Studio (local)` preset. No key is needed on loopback.
- **Hosted**: pick a preset (OpenAI, OpenRouter, Groq, DeepSeek, Mistral, Together). The endpoint and a starting model are filled in, and consent to send text off-machine is recorded. Paste your key, press **Save key**, then **Test connection**.
- **Anything else**: pick `Custom endpoint`, enter the URL, the key and the model name by hand.

**Test connection** performs a real HTTP call. It reports the status and lists the models the endpoint offers; clicking one selects it, so a stale model name is never a dead end.

The key stays in the local database on this drive. It is redacted from API responses, error messages, audit records and model output. A remote `Ask AI` action asks for confirmation before sending the finding and a short source excerpt.

From a terminal:

```bat
roottrace.cmd ai status
roottrace.cmd ai test
roottrace.cmd ai ask "why does the build fail?" --yes
```

## CLI

```bat
roottrace.cmd scan D:\work\my-app
roottrace.cmd analyze D:\work\my-app
roottrace.cmd diagnose D:\work\my-app
roottrace.cmd graph D:\work\my-app --dot > graph.dot
roottrace.cmd report D:\work\my-app --format html,json
roottrace.cmd status
roottrace.cmd doctor
```

Exit codes: `0` success, `1` runtime/test failure, `2` invalid input or policy refusal.
