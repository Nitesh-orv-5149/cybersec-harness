# CyberSec Harness folder guide

CyberSec Harness runs from this repository and opens a separate application folder passed through `--project`. The target stays in its own repository with its own dependencies and workbench configuration.

```text
services/
  dashboard/     React interface
  orchestrator/  Python agent and verification workflows
  service/       Node.js API, project lifecycle, and execution engine
docs/           Project references and historical plans
examples/       Example configuration for external targets
```

## How a request moves through the harness

1. The Node service registers the external project, reads its configuration, and watches saved files.
2. The dashboard reads graphs, findings, and run history through HTTP. WebSocket events tell it when to refresh.
3. For an assigned browser task, the Python orchestrator sends structured actions to the Node service, which runs Playwright and returns the current page observation. Ollama chooses actions in the free-form browser workflow. The predefined verification workflow uses fixed checks and prompts before the optional additional step.
4. The service owns the managed local app process, browser session, result storage, and screenshot artifacts.

## Inside `services/service`

| Path | Job |
|---|---|
| `src/cli.ts` | Starts the service and registers project folders passed on the command line. |
| `src/server.ts` | Defines HTTP routes and WebSocket updates and serves the built dashboard. |
| `src/project.ts` | Manages one monitored project, including file watching, graph refreshes, and run lifecycle. |
| `src/config.ts` | Validates the harness settings and the target's workbench configuration. |
| `src/analyzer/` | Parses JavaScript and TypeScript, links routes and code symbols, and answers impact and reachability queries. |
| `src/browserAgent/` | Runs interactive Playwright sessions. Routes validate actions, sessions own the browser, scope restricts requests to the managed local origin, and observation and telemetry modules return page evidence. |
| `src/browser.ts`, `src/compare.ts` | Run configured browser scenarios and compare baseline and candidate results. |
| `src/snapshots.ts`, `src/runner.ts` | Capture source snapshots and start and stop managed copies using approved project commands. |
| `src/security/` | Contains the dependency, secret, infrastructure, API, and web scanner adapters. Shared code manages tool readiness, execution, and finding correlation. |
| `src/findings.ts` | Produces findings from graph observations and application run results. |
| `src/agentMemory.ts`, `src/store/` | Expose agent run and memory endpoints and manage MongoDB collections, schemas, and queries. |
| `test/` | Contains service tests and small test-specific fixtures. Some tests opt in to the separate sample app. |

## Inside the other services

- `services/dashboard/src/views/` holds the UI pages. `api.ts` talks to the backend, and `App.tsx` coordinates navigation and live project updates.
- `services/orchestrator/main.py` is the Python entry point. `browser_agent.py` implements model-driven browser tasks and the structured browser session client. `browser_verify.py` runs the fixed sample-app checks. `harness.py` and `agent_memory.py` call the backend. `llm.py` handles calls to the local model.
