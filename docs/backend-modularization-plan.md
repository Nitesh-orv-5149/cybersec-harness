# Backend modularization plan

## Proposed layout

```text
services/backend/
  cli.ts
  server.ts
  tools/
    browser/
      playwright/       Sessions, UI actions, observations, and telemetry
    api/
      schemathesis/     OpenAPI-based contract checks
    security/
      dependency/
        npm-audit/
        osv-api/
        osv-scanner/
        trivy/
      secrets/
        gitleaks/
      infrastructure/
        checkov/
      web/
        nuclei/
    code-analysis/      Code graph, reachability, and impact
  workspace/            External target registration and lifecycle
  verification/         Baseline and candidate comparison workflows
  memory/               Agent runs, events, and project-scoped recall
  store/                Existing MongoDB connection and project persistence
test/                   Backend tests and fixtures
```

## Ownership

- Each tool folder owns its inputs, execution, and result parsing. Shared scanner readiness, process execution, and finding aggregation can stay shared where existing callers need them. Playwright and Schemathesis keep separate entry points.
- `workspace/` is the proposed name for the code that registers a target folder, reads its configuration, watches saved files, and manages snapshots and temporary app processes. The target app lives in its own folder.
- `verification/` coordinates baseline and candidate runs and compares results. It calls browser and workspace capabilities. `server.ts` wires routes, WebSocket updates, and the dashboard.
- `memory/` owns persisted agent runs, events, and project-scoped recall. Live browser state lives with Playwright. The existing `store/` continues to provide MongoDB access for project data. Tool-specific caches can sit with their tools.

## Migration order

1. Flatten the backend's `src/` into the package root. Update TypeScript input paths and root test imports. Keep the CLI build output at `dist/cli.js` and verify how the backend locates the dashboard.
2. Move the existing Playwright files into `tools/browser/playwright/`. Verify the Python integration, local scope, cancellation, and screenshot retrieval through the existing routes.
3. Move API and security adapters by category. Preserve current HTTP routes, run approvals, tool IDs, and finding formats. Check the offline fixtures for each group after moving it.
4. Move the analyzer to `tools/code-analysis/`. Extract workspace, verification, and memory responsibilities from the current project and route code. Preserve MongoDB collection names and artifact paths.

## Future per-user memory

The [future user storage plan](future/user_storage.md) covers memory shared across one user's projects.
