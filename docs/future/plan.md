# Future plan for connecting apps to hosted CyberSec Harness

The local harness registers a project folder and runs Playwright on the user's machine. A hosted dashboard needs a separate way to link a project to an app and receive evidence. The dashboard prototype leaves Connect app blank while these choices are open.

## Connection options

| Option | How it would work | Tradeoff |
|---|---|---|
| Local connector for private apps | The user pairs the local harness with a hosted project. The harness opens an outbound HTTPS connection and uploads a summary after a user-started verification. | Reuses the local project and browser. The user needs the harness installed and running. |
| Direct connection for hosted apps | The app owner proves control of an exact origin, then grants access for a defined, read-only check. A hosted browser could run that check in an isolated session. | Removes the local install for public apps. Requires origin verification, rules for permitted network destinations and redirects, and ongoing checks that ownership is still valid. |

Start with the local connector and manual summary uploads. This gives the hosted dashboard a useful history view while the existing harness continues to own browser execution. Defer a direct hosted connection until ownership and network isolation have their own design and tests.

## First version

1. **Register a hosted project.** A signed-in project owner creates a project and requests a short-lived, single-use pairing code. The local harness redeems the code over HTTPS. Before confirming, the user sees the account, project, exact local origin, and categories of data that can be uploaded.
2. **Limit what the connector can do.** Give each connector a credential tied to one tenant and project, with permission to upload verification summaries. The hosted service derives the destination from that credential and validates each upload. The user selects the authorized app locally. A change to its scheme, host, or port requires fresh approval. Keep browser actions and predefined verification in the local harness.
3. **Show useful status.** When connection UI is ready, show the selected app, connected or offline status, last sync time, and a Disconnect action. Identify whether a result is a local record or a hosted copy, and show when it was uploaded.
4. **Disconnect cleanly.** Revoke the connector credential and reject later uploads. Clear any local upload queue for that connection. Keep prior records subject to the project's retention and deletion settings. Reconnection uses a new pairing code and a new credential.

## Data boundaries

- **Hosted** receives project ID, verification name, status, timing, and a redacted summary the user can preview before upload. Apply project access checks to every history read as well as every write.
- **Local** keeps source files, credentials, cookies, raw browser traffic, screenshots, and full logs. Consider explicit artifact sharing in a later phase.
- **Transport** carries validated summary records over authenticated HTTPS. The connector exposes no inbound listener, general-purpose tunnel, or remote command interface. Browser sessions stay scoped to the locally approved origin.

## Open decisions

- Who may pair, revoke, or reconnect an app in a shared project?
- How long should hosted summaries be retained, and who may delete them?
- For a later direct connection, what proof establishes exact-origin control, and when does that proof expire? How will app owner approval be recorded separately?

## Acceptance checks

- An authorized owner can pair one local app and upload a redacted summary to the correct project.
- An expired or reused code fails. A credential for one project cannot upload to or read another project's results.
- Editing the approved origin requires fresh consent, and leaving that origin is blocked during local verification.
- Disconnect blocks later uploads, including from a previously paired client. Reconnecting creates a fresh credential.
- An offline connection shows when data last synced. An upload failure preserves the local verification result.
- The hosted record contains the approved summary fields. Source files, credentials, raw traffic, and screenshots stay local.
