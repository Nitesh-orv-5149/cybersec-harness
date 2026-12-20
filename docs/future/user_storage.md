# Future shared per-user storage

Add a durable store for preferences, workflow defaults, and user-approved feedback that should carry across projects for the same user.

The current backend keeps project-scoped agent memory in `services/backend/memory/` and uses the existing MongoDB store. Browser session state lives with Playwright. Findings, screenshots, and run evidence stay associated with their project.

## Decisions before implementation

1. Establish a stable user identity and use it to authorize every read and write. Keep project access checks in place for references to project data.
2. Define which records can carry across projects. Start with explicit preferences and feedback. Keep raw tool output, credentials, and session data out of per-user recall.
3. Provide a way for the user to inspect, edit, and delete saved records. Define retention and expiry before enabling automatic writes.
4. Test cross-user isolation, removal of deleted data from recall, and coexistence with existing project-scoped memory.

This plan introduces no collections, APIs, or migration.
