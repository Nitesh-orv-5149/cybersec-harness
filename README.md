# CyberSec Harness

> **Autonomous Local-First Security Engineering Workbench & AI Agent Harness**  
> *Real-time AST code reachability, visual website regression verification, multi-tool security orchestration, and intelligent episodic memory powered by MongoDB & local SLMs.*

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Node.js](https://img.shields.io/badge/Node.js-20%2B-brightgreen.svg)](https://nodejs.org/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://python.org/)
[![MongoDB](https://img.shields.io/badge/MongoDB-6.0%2B%20%7C%20Atlas-forestgreen.svg)](https://www.mongodb.com/)
[![Ollama](https://img.shields.io/badge/Ollama-Local%20SLM-black.svg)](https://ollama.ai/)

---

## Brief of the Developer Tool (CyberSec Harness)

**CyberSec Harness** is a privacy-first, developer-centric security workbench designed to bridge the gap between static code analysis, active dynamic scanning, and autonomous AI-assisted remediation. Modern application security tools are either slow batch CI scanners that flood developers with noisy alerts or cloud LLM wrappers that leak proprietary source code and lack state awareness.

CyberSec Harness runs **100% locally on your machine**:
1. **Watches Your Codebase in Real-Time:** Using TypeScript Compiler AST APIs, it builds a live, queryable dependency graph mapping `Endpoints → Handlers → Services → Database Ops → Sensitive Sinks`.
2. **Visual & Functional Web Verification:** Automatically spins up ephemeral isolated snapshots of your application (baseline vs. current working tree) and runs Playwright-driven browser scenarios with pixel-level and DOM regression diffing.
3. **Autonomous AI Security Agent:** Powered by local Small Language Models (e.g., `IHA089/drana-infinity-1.5b` or `qwen3:4b`), the agent inspects modified code paths, dynamically selects the most relevant security scanners, and executes targeted endpoint probes (`auth_probe`, `sqli_probe`, `secret_scan`).
4. **Deep MongoDB-Powered Episodic & Semantic Memory:** Unlike stateless scanners, CyberSec Harness stores complete agent execution traces, evidence chains, and historical vulnerability states in MongoDB, allowing the agent to remember past findings, prevent redundant probes, and track finding lifecycles across code iterations.

---

## System Architecture

The following diagram illustrates the complete end-to-end dataflow of CyberSec Harness:

```mermaid
flowchart TD
    subgraph Developer_Workspace["Developer Workspace"]
        FS["Filesystem / IDE Events"]
        Code["Target Application Source\n(Sample App / OWASP Juice Shop)"]
    end

    subgraph Core_Service["Local Workbench Service (Node.js / TypeScript :4317)"]
        Watcher["Chokidar File Watcher & Debounce Queue"]
        AST["AST Code Graph Engine\n(TS Compiler API)"]
        Snapshots["Isolated Snapshot Engine\n(Content-Addressed Copies)"]
        Runner["Runner & Process Isolation"]
        ScannerHub["Security Tool Orchestrator\n(Gitleaks, Checkov, Trivy, OSV, Schemathesis, Nuclei)"]
        Verifier["Playwright Browser Verifier\n(Pixelmatch + DOM Assertions)"]
    end

    subgraph AI_Orchestration["AI Agent Orchestrator (Python : Ollama)"]
        Agent["Autonomous Agent Loop\n(Drana-Infinity 1.5B / Qwen 4B)"]
        Tools["Dynamic Probe Suite\n(auth_probe, sqli_probe, secret_scan)"]
    end

    subgraph Storage_Layer["MongoDB Database (Local or Atlas)"]
        M1["agent_runs & agent_events\n(Episodic Memory)"]
        M2["agent_memories\n(Semantic Memory with TTL & Evidence)"]
        M3["graph_findings & security_observations\n(Deduplicated Vulnerabilities)"]
        M4["website_runs & verification_records\n(Visual Diff & Fix Lifecycle)"]
    end

    subgraph UI_Layer["Apple-Glass Dashboard (React + Cytoscape :4317)"]
        GraphUI["Interactive AST Reachability Graph"]
        AgentUI["Live Agent Terminal & Memory Inspector"]
        DiffUI["Baseline vs Current Visual Comparison"]
        FindingsUI["Remediation & Finding Cards"]
    end

    %% Event Connections
    FS --> Watcher
    Watcher --> AST
    AST -->|WebSocket Stream| UI_Layer
    AST -->|Requested graph context| Agent
    Code --> Snapshots
    Snapshots --> Runner
    Runner --> Verifier
    Runner --> ScannerHub
    ScannerHub --> M3
    Verifier --> M4

    %% Agent Connections
    Agent --> Tools
    Tools -->|HTTP Probes| Code
    Agent <-->|Read / Write Memory| M1
    Agent <-->|Query Facts & Procedures| M2
    Agent -->|Telemetry Stream| AgentUI

    %% Storage to UI
    Storage_Layer <-->|Aggregations & History| Core_Service
    Core_Service <-->|Live WebSocket| UI_Layer
```

### Component Breakdown
- **AST Code Reachability Engine (`services/backend`):** Employs the TypeScript compiler API to extract semantic symbols, endpoint registrations, middleware chains, and tainted dataflows toward sensitive sinks (e.g., `db.query`, file writes, shell exec).
- **Security Scanner Suite:** Aggregates static and dynamic tools into unified canonical findings:
  - *Dependencies:* OSV.dev API, OSV-Scanner, npm audit, Trivy.
  - *Secrets:* Gitleaks 8.19+ (with regex redaction and entropy scoring).
  - *Infrastructure as Code (IaC):* Checkov 3.x (Dockerfiles, Kubernetes, Terraform).
  - *API Fuzzing & Web Scans:* Schemathesis 4.x and Nuclei 3.x.
- **AI Agent Orchestrator (`services/orchestrator`):** Python workflows for assigned browser tasks, predefined browser verification, and on-demand API change inspection.
- **Dashboard (`services/dashboard`):** Modern React SPA featuring fluid glassmorphism, responsive Cytoscape.js directed acyclic graphs, live agent execution telemetry, and an auto-scrolling MongoDB memory inspector.

---

## Technical Approach

### 1. Incremental AST Diffing & Call Graph Reachability
Instead of re-analyzing the entire workspace on every keystroke, CyberSec Harness implements an incremental TypeScript compiler language service. When a file is modified:
- File ASTs are parsed and diffed against the previous snapshot.
- Impact propagation traversals determine which HTTP routes or client components depend on the modified function.
- High-risk paths reaching unparameterized database queries or unauthenticated endpoints are immediately highlighted in orange on the live dashboard.

### 2. Autonomous Local SLM Tool Planning
Rather than invoking high-latency, cloud-based LLMs that introduce security and privacy risks:
- We fine-tune / prompt specialized small models (such as `IHA089/drana-infinity-1.5b` or `qwen3:4b-instruct`) running entirely on local CPU/GPU via Ollama.
- For assigned browser tasks, Ollama chooses actions from observations returned by Playwright.
- The agent uses structured JSON schema tool calls to select only ready and relevant security probes (e.g. skipping SQLi testing if an endpoint has no database dependencies).

### 3. Dual-Branch Visual & Functional Verification
To prevent false-positive alerts:
- The harness creates an isolated, disposable content-addressed snapshot of the application.
- Both the **baseline** (clean branch/commit) and the **current candidate** (working tree) are executed in parallel process groups.
- Playwright executes real browser interactions, and `pixelmatch` computes visual regressions with dynamic timestamp masking.
- Observations link directly back to the specific network requests captured during the browser session.

---

## Usage of MongoDB in Depth and How Uniquely It's Used

MongoDB serves as the backbone of CyberSec Harness, moving far beyond a traditional database to act as an **active cognitive memory and verification engine**.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                       CYBERSEC HARNESS MONGODB SCHEMA                       │
├───────────────────────────────┬─────────────────────────────────────────────┤
│ Core Security Collections     │ AI Agent Memory & Cognition Collections     │
├───────────────────────────────┼─────────────────────────────────────────────┤
│ • graph_findings              │ • agent_runs (Execution Sessions)           │
│ • security_observations       │ • agent_events (Episodic Memory Stream)     │
│ • file_events                 │ • agent_memories (Semantic Long-Term Store) │
│ • graph_snapshots             │ • agent_requirements (Policy & Compliance)  │
│ • website_runs                │                                             │
│ • verification_records        │                                             │
└───────────────────────────────┴─────────────────────────────────────────────┘
```

### Unique Architectural Highlights of MongoDB in CyberSec Harness:

#### 1. Dual-Tiered Validation: Application Types + Native `$jsonSchema`
To guarantee absolute data integrity from autonomous agent writes without crashing the service, CyberSec Harness enforces validation in two stages:
1. **Pre-flight TypeScript Validators:** Clean and sanitize payloads, redact secrets, and validate bounds before sending queries.
2. **Database-Enforced `$jsonSchema`:** Every collection is initialized with strict MongoDB schema validation rules. Even if an experimental LLM generates unexpected fields or payload structures, MongoDB rejects invalid mutations at the database level.

#### 2. Episodic vs. Semantic Memory Architecture for AI Agents
The orchestrator implements cognitive science memory separation:
- **Episodic Memory (`agent_events`):** A chronological, immutable sequence of every thought, plan, tool call, duration, and raw output generated during a run.
- **Semantic Long-Term Memory (`agent_memories`):** Distilled facts, procedures, and feedback about specific endpoints or packages.
  - *Subject Indexing:* Compound indexes over `(projectId, subject.type, subject.key)` allow instant lookup (e.g., `subject.type: "endpoint"`, `key: "GET /api/orders/:id"`).
  - *Evidence Chains:* Every memory must link to supporting observation IDs (`evidence: [{ kind: "finding", id: "..." }]`). An agent-written memory without evidence is automatically stored as `unverified` with `low` confidence.

#### 3. Dynamic Memory-Aware Probe Pruning
To prevent redundant load on target servers:
- Before running an active security probe (e.g., `sqli_probe`), the agent queries `agent_memories`.
- If an endpoint was already verified clean under the current AST graph hash, the agent prunes the probe from its plan and logs:  
  `sqli_probe skipped (memory: already clean)`.
- If code changes alter the AST of the handler, the graph hash changes, invalidating the memory and prompting a re-test.

#### 4. Automatic Expiry with Native TTL Indexes
Security findings and dynamic observations have natural lifespans. The `agent_memories` collection leverages MongoDB **TTL (Time-To-Live) indexes** on `expiresAt`:
```javascript
db.agent_memories.createIndex(
  { expiresAt: 1 },
  { expireAfterSeconds: 0, partialFilterExpression: { expiresAt: { $exists: true } } }
);
```
Temporary runtime facts automatically expire without needing background cron sweeps.

#### 5. Hybrid Keyword + Semantic Memory Search
When the agent needs to recall relevant past findings or procedures, it performs a **hybrid two-phase search** against `agent_memories`:
- **Keyword Phase:** MongoDB text index (`$text`) matches exact tool names, endpoint paths, CVE/GHSA identifiers, and CWE tags — ensuring zero missed exact-match recalls.
- **Semantic Phase:** Vectorized embeddings of memory content (via `nomic-embed-text` through Ollama) are stored as dense arrays and queried using MongoDB Atlas Vector Search (or a cosine-similarity aggregation pipeline locally). This catches semantically related findings even when the wording differs, e.g., "header missing auth" matching a prior memory about "no Authorization header check".
- The **reciprocal-rank fusion (RRF)** of both result sets is used to rerank candidates, giving accurate, context-aware recall across thousands of stored observations without needing a separate vector database.

#### 6. Cross-Collection Aggregation Pipelines
Complex security metrics are computed directly in the database via MongoDB Aggregation Pipelines:
- **Finding Deduplication & Grouping:** Grouping multi-scanner outputs (`security_observations`) into canonical `graph_findings` based on common advisory identifiers, CWE classifications, and affected source files.
- **Regression Detection:** Comparing finding sets between baseline snapshots and candidate runs to flag newly introduced vulnerabilities.

---

## Setup Instructions

### Prerequisites
- **Node.js:** v20.x or higher (v22+ recommended)
- **Python:** v3.10+ with `pip` and virtual environment support
- **MongoDB:** v6.0+ (Local Community Edition or MongoDB Atlas cluster)
- **Ollama:** For local SLM inference ([ollama.ai](https://ollama.ai))

### 1. Clone & Install Dependencies
```bash
git clone https://github.com/your-username/cybersec-harness.git
cd cybersec-harness

# Install project workspaces and Playwright browser
npm install
npx playwright install chromium

# Build the dashboard and backend
npm run build
```

### 2. Configure Environment & MongoDB
Create a `.env` file in the root directory:
```bash
cp .env.example .env
```
Edit `.env` with your MongoDB connection details:
```env
WORKBENCH_PORT=4317
WORKBENCH_MONGO_URI=mongodb://127.0.0.1:27017
WORKBENCH_MONGO_DB=cybersec_harness
WORKBENCH_DATA_DIR=~/.local/share/workbench
```
*(If using **MongoDB Atlas**, simply paste your standard `mongodb+srv://...` URI).*

### 3. Download the Local SLM (Ollama)
We recommend **Drana-Infinity 1.5B** for fast, precise security tool selection (~110ms inference):
```bash
ollama pull IHA089/drana-infinity-1.5b:1.5b
```
*(Alternatively, `qwen3:4b-instruct-2507-q8_0` or `luisppb16/gemma4-e4b-SecOps` can also be used).*

### 4. Setup the AI Orchestrator Environment
```bash
python3 -m venv services/orchestrator/.venv
services/orchestrator/.venv/bin/pip install -r services/orchestrator/requirements.txt
```

---

## Connect a target application

Keep the target in its own folder. Install its dependencies there and configure its build and start commands in its own `workbench.config.json`. The harness watches saved files in the registered project. See the [folder guide](harness_architecture.md) for how the services fit together.

```sh
npm run start -- --project ../my-app
```

Open the dashboard at [127.0.0.1:4317](http://127.0.0.1:4317).

In the new **Agent workspace**, select a registered project to see its recorded activity and open findings. For `sample-app`, review and approve the app commands there, then select **Run homepage check**. The backend uses the orchestrator's `.venv` to run the predefined Playwright check and records the result in MongoDB.

## Run an assigned browser task

With the harness service monitoring your external app and Ollama running, select the project and approve its build and start commands in the **Agent workspace**. Then assign a UI task from the orchestrator's Python environment.

```sh
python services/orchestrator/browser_agent.py --project my-app "Open the homepage and take a screenshot"
```

The service builds and runs a managed copy of the app for the Playwright session. The command reports whether the task completed and closes the session. Open the dashboard's **Agent** tab to follow the run and expand the screenshot action to open the saved image. Use `--model` to select another installed Ollama model.

## Inspect API changes on demand

The backend updates the code graph when watched files are saved. Run the API change tool explicitly to read the latest affected endpoints from that graph.

```sh
python services/orchestrator/main.py --inspect-api-changes --project my-app
```

This command queries the local backend and prints JSON. API contract testing remains a separate tool in the backend.

### Verify predefined sample-app browser requirements

The predefined Orders checks are specific to the separately maintained `sample-app`. Start the harness with `npm run start -- --project ../sample-app`. Then approve the project's build and start commands in the **Agent workspace** and run:

```sh
python services/orchestrator/main.py --verify-browser --project sample-app
```

The baseline checks that the homepage renders successfully and that only passive HTTP methods appear in the captured initial load. In an interactive terminal, type `yes` at the prompt to allow one empty order submission. That optional check verifies the visible validation message and HTTP 400. Declining or running noninteractively skips it. Both checks use the same managed app session, and the **Agent** tab displays the results and screenshots.

## Tests with the external sample app

Run `npm test` for the harness tests. The backend suite and its fixtures are in the root `test/` folder. Set `WORKBENCH_TEST_SAMPLE_APP` to the absolute path of the external sample app to include tests that depend on its exact code, routes, and pages. The browser verification integration also needs `WORKBENCH_TEST_PYTHON` set to a Python interpreter with the orchestrator requirements installed, plus Playwright Chromium or Chrome.

## User Flow Edge Cases & How We Solved Them

Running a stateful, multi-process security harness on a developer's local machine surfaces edge cases that cloud tools never face. Here is how CyberSec Harness handles each one:

| Edge Case | Symptom | Solution |
|---|---|---|
| **False positive vulnerability** | Scanner flags a safe endpoint as critical, causing alert fatigue | Every finding card shows the raw probe request, response, and code path that triggered it. A reviewer can mark a finding `rejected` (with a reason) in the dashboard; the rejection is stored as a `human_review` record in MongoDB. The agent reads rejected findings before probing and skips re-raising them — it will not re-alarm on the same false positive after a human has dismissed it. |
| **Same CVE across multiple packages** | Analysts receive duplicate alerts for a single root cause | Findings are deduplicated by `(advisory_id, affected_version)` across all scanner sources inside MongoDB aggregation. A single canonical `graph_finding` document links every scanner observation and every affected package that shares the advisory — one card per actual vulnerability, not one card per scanner hit. |
| **Vulnerability silently disappears between scans** | A removed dependency no longer shows up, but the fix was never verified | The harness distinguishes `resolved` (version removed from lockfile) from `not_currently_observed` (scanner did not find it this run). A finding moves to `resolved` only when the lockfile provably no longer contains the version, and a `verified_fixed` record is written. A scanner that simply failed or timed out cannot accidentally close a finding. |
| **Critical finding during a refactor** | Developer edits code mid-scan; results could refer to an already-changed state | Every finding observation is stamped with the **AST graph hash** at the time of the scan. If the developer saves again and the hash changes before the developer reads the alert, the dashboard shows the finding against the snapshot it was found in, not the current file — so the reproduction steps always match the evidence. |
| **Scanner reports a vulnerability the agent cannot reproduce** | auth_probe / sqli_probe returns clean, but Gitleaks / OSV flagged something | The harness surfaces both results side by side in the finding card. Scanner-sourced findings (static / advisory) and probe-sourced findings (runtime) are kept as separate observation types and never merged — a static hit cannot be dismissed by a clean runtime probe alone. |
| **Endpoint probed with wrong authentication context** | auth_probe returns 403 everywhere because the test token is invalid | The probe result (status code + headers) is shown verbatim in the agent transcript. The agent distinguishes a `401/403` caused by a missing auth token from a legitimate "properly protected" result using the presence of a `WWW-Authenticate` response header, and labels ambiguous cases as `inconclusive` rather than `clean`. |
| **Vulnerability in a test/dev dependency only** | OSV flags a package only in `devDependencies`; production is safe | Each finding states its package-use context: `declared_not_imported`, `transitive`, `called_from_analysed_code`, etc. Dev-only packages that the code graph confirms are never imported in production routes are labelled accordingly — a security engineer can triage by context, not just severity. |
| **Agent probes a third-party or production URL** | Misconfigured target URL causes active probes to hit live systems | The orchestrator's `SAMPLE_APP_URL` is validated as a loopback or private-range address before any probe is dispatched. If a non-loopback host is detected, all active probes (auth, sqli, secret_scan) are blocked and a warning is shown — the harness cannot be accidentally used to attack external systems. |
| **Two security engineers reviewing the same project simultaneously** | Concurrent finding reviews create conflicting state | Review records (`approved`, `rejected`, `needs_changes`) are stored as append-only documents in MongoDB with a `reviewerId` and timestamp. The last human review wins for display, but all prior reviews are preserved in the observation history so neither reviewer's notes are silently overwritten. |
| **Regression: a previously fixed vulnerability reappears** | Developer re-introduces a vulnerable package version after upgrade | The harness compares each new scan against closed findings. If a `resolved` finding's advisory ID reappears for the same package with the same or newer version, it is flagged as a **potential regression** with a link to the original `verified_fixed` record — clearly distinguished from a new first-time finding. |

---
