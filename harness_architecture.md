# CyberSec Harness folder guide

CyberSec Harness runs from this repository and opens a separate application folder passed through `--project`. The target stays in its own repository with its own dependencies and workbench configuration.

```text
services/
  dashboard/     React interface
  orchestrator/  Python agent and verification workflows
  backend/       Node.js API, project lifecycle, and execution engine
docs/           Project references and historical plans
examples/       Example configuration for external targets
test/           Backend tests and fixtures
```

## How a request moves through the harness

1. The Node service registers the external project, reads its configuration, and watches saved files.
2. The dashboard reads graphs, findings, and run history through HTTP. WebSocket events tell it when to refresh.
3. For an assigned browser task, the Python orchestrator sends structured actions to the Node service, which runs Playwright and returns the current page observation. Ollama chooses actions in the free-form browser workflow. The predefined verification workflow uses fixed checks and prompts before the optional additional step.
4. The service owns the managed local app process, browser session, result storage, and screenshot artifacts.

## Inside `services/backend`

| Path | Job |
|---|---|
| `cli.ts`, `server.ts` | Start the backend, register targets, expose HTTP and WebSocket updates, and serve the built dashboard. |
| `config.ts`, `workspace/` | Validate project settings, watch files, capture snapshots, and manage local target processes. |
| `tools/code-analysis/` | Parse JavaScript and TypeScript, link routes and code symbols, and answer impact and reachability queries. |
| `tools/browser/playwright/` | Run interactive sessions and configured scenarios, enforce the local target boundary, and return page observations and telemetry. |
| `tools/api/` | Integrate API contract checking. |
| `tools/security/` | Integrate dependency, secret, infrastructure, and web scanners. Shared code manages readiness, execution, and finding correlation. |
| `verification/`, `findings.ts` | Compare browser results and build findings from graph observations and application runs. |
| `memory/` | Implement agent runs, events, and project-scoped recall using the existing persistence layer. |
| `store/` | Manage the existing MongoDB connection and project data. |

Backend tests and fixtures live in the repository's root `test/` folder. Some tests opt in to the separate sample app.

[Future shared per-user storage](docs/future/user_storage.md) is separate from the current agent memory.

## Inside the other services

- `services/dashboard/src/views/` holds the UI pages. `api.ts` talks to the backend, and `App.tsx` coordinates navigation and live project updates.
- `services/orchestrator/main.py` selects an explicit workflow. `api_changes.py` reports affected endpoints from the current backend graph. `browser_agent.py` implements model-driven browser tasks and the structured browser session client. `browser_verify.py` runs the fixed sample-app checks. `harness.py` and `agent_memory.py` call the backend. `llm.py` handles calls to the local model.
