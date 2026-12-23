# Agent reliability and finding evidence plan

Reduce false positives by requiring evidence for findings and making run history clear enough to review tool use. Verify the reporting changes with stored results and deterministic fixtures in the existing lab scope.

## Implemented

Find Issues saves a MongoDB run record before launching the worker for registered projects and standalone local apps. The dashboard can list saved runs, open their traces, and delete individual completed, failed, or cancelled runs and their trace events. The project selector sits below the Findings toggle.

The scan client validates the returned run ID and result shape. The trace keeps the underlying scan ID and distinguishes successful, failed, incomplete, and skipped outcomes. The dashboard labels agent-submitted findings as unverified, including legacy claims. The run trace also labels model-suggested routes as unverified.

The configured Atlas hostname returned a DNS resolution error. The backend still initializes the existing schema-backed collections on a successful connection. Live collection setup and the historical run audit remain pending.

## Findings from the initial review

- The agent findings endpoint previously stored submissions as observed and open, even without evidence. It now presents them as unverified pending review.
- Agent event writes are best effort. The trace can omit a call when recording fails. Missing events alone cannot establish that the API mapper or browser was skipped.
- Browser verification is a separate CLI command from Find Issues. That distinction does not establish which command or path a historical run used.
- Find Issues previously returned a start timestamp without a persistent run ID. This made it harder to match the dashboard action to a saved trace.
- A dependency readiness exception was silently discarded. The final summary counted tools selected as tools used, even if a tool failed. The saved trace now records readiness errors and the summary identifies the number selected.
- The Harness API did not return the project list during this review. Prior run outcomes, guessed routes, and tool omissions remain unverified.

## Proposed implementation

1. **Reconstruct the baseline.** Read the affected run traces, findings, and available tool artifacts. For each disputed finding, record the claimed method and route, the source of that route, the observation supporting the claim, and the review outcome. Record mapper and browser outcomes as complete, failed, explicitly skipped, or unknown. Preserve unknowns when traces are incomplete.
2. **Enforce evidence at the backend.** Require an existing observation from the same project and run before displaying an agent submission as observed. A route claim must match the method and normalized route in the referenced inventory or observation. Route provenance establishes route identity. The finding still needs evidence supporting its specific claim. Keep unsupported submissions reviewable as unverified and preserve older records without silently upgrading their status.
3. **Make the dashboard reflect the evidence.** Show the source of observed findings and the reason a claim remains unverified. Report trace failures and explicit skips distinctly. Keep unknown coverage visible when the trace is incomplete.
4. **Verify the normal path with fixtures.** Submit an invented route, a real route with unrelated evidence, a cross-project reference, and a supported claim. Only the supported claim should appear as observed. Replay a tool failure, an explicit skip, and a missing trace event. Verify backend connectivity, scope validation, request handling, progress reporting, and findings presentation independently.

## Broader orchestration changes

- Give each accepted dashboard run a durable ID. Use it for progress, diagnostics, findings, and cancellation. Test startup failure, worker failure, cancellation, and reload against mock workers.
- Record readiness errors and derive the summary from recorded outcomes. A clean result, a failed tool, and unknown coverage must be distinguishable. Test a run with one successful mock result and one failure. Reload it and verify both outcomes are still visible.
- Change tool result contracts only where the audit identifies missing information needed for reporting. Use saved or mocked mapper and browser results to verify that the dashboard can show their origin, outcome, and evidence.

## Design choice

Start with the backend evidence rule and auditable reporting. Prompt wording can explain the reporting contract, but it cannot enforce it. A deterministic workflow fits evidence validation and dashboard status. Consider tool result schema changes only if stored artifacts lack stable identifiers or structured provenance needed by the validator.
