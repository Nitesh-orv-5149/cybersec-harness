"""Thin client for the local Qwen model served by Ollama."""
import json
import requests

OLLAMA_URL = "http://127.0.0.1:11434/api/chat"
MODEL = "IHA089/drana-infinity-1.5b:1.5b"

# Endpoint probes run locally against the running sample-app; dependency scanners are the real
# tools the harness service runs against the project's lockfile and persists.
ENDPOINT_TOOLS = {"auth_probe", "sqli_probe", "secret_scan"}
DEPENDENCY_TOOLS = {"osv-api", "npm-audit", "osv-scanner", "trivy"}

TOOL_MENU = """Endpoint probes (run against the changed HTTP endpoint):
- auth_probe: requests the endpoint with no auth header, flags if it still succeeds
- sqli_probe: sends a quote-breaking payload into a path param, flags a server crash
- secret_scan: greps source for hardcoded-secret-shaped strings

Dependency vulnerability scanners (run against the project's package-lock.json):
- osv-api: queries the OSV.dev advisory database for known-vulnerable package versions
- npm-audit: runs `npm audit` against the registry's advisory endpoint
- osv-scanner: runs the OSV-Scanner binary over the lockfile
- trivy: runs Trivy's vulnerability scanner over the dependency tree
"""


def _memory_block(memories: list[dict]) -> str:
    """Render recalled [finding]-tagged memories as lines that name the exact tool each one is
    about, parsed from subject.key ("<tool>|<method> <path>") — never left for the model to
    infer from prose, since that's exactly how a live test found it misattributing memories."""
    if not memories:
        return ""
    lines = []
    for m in memories:
        tool = m["subject"]["key"].split("|", 1)[0]
        text = m["content"].removeprefix("[finding] ")
        lines.append(f"- {tool}: finding — {text}")
    return (
        "\nMemory from earlier runs on this endpoint (each line names the exact tool it's about):\n"
        + "\n".join(lines)
        + "\nThese are past findings, not guarantees they still reproduce — re-run them if you think "
        "they're still relevant; this is just context, not an instruction to skip.\n"
    )


def choose_tools(endpoint: dict, available: list[str], memories: list[dict] | None = None) -> tuple[list[str], str]:
    """Ask the model which of the currently-available tools are worth running for this change.
    `available` is the set the orchestrator can actually run right now (ready scanners + probes).
    `memories` are past [finding] memories for tools in `available` that are NOT deterministically
    clean (that filtering happens in the caller) — informational context, not a skip instruction.
    Returns (chosen_tools, reason). `reason` is "llm: <model>" on a real decision, or a
    "fallback: ..." string when the model was unreachable/unusable and all tools are run."""
    prompt = (
        f"{TOOL_MENU}{_memory_block(memories or [])}\n"
        f"A code change was just detected affecting this endpoint: {endpoint['method']} {endpoint['path']}.\n"
        f"Only these tools are available right now: {available}.\n"
        'Reply with ONLY a JSON array of tool names to run, e.g. ["auth_probe", "osv-api"]. '
        "Pick every available tool that could plausibly apply; do not explain."
    )
    try:
        res = requests.post(
            OLLAMA_URL,
            json={"model": MODEL, "messages": [{"role": "user", "content": prompt}], "stream": False},
            timeout=60,
        )
        res.raise_for_status()
        content = res.json()["message"]["content"]
        names = json.loads(content[content.index("["): content.rindex("]") + 1])
        chosen = [n for n in names if n in available]
        if chosen:
            return chosen, f"llm: {MODEL}"
        return list(available), f"fallback: {MODEL} returned no valid tool names"
    except (requests.RequestException, KeyError, ValueError, json.JSONDecodeError) as e:
        print(f"[llm] could not get a decision ({e}), running all available tools")
        return list(available), f"fallback: model unreachable ({type(e).__name__})"


FULL_ARSENAL_MENU = """CyberSec Agent Tool Arsenal:
Static & Source Analysis:
- ast_reachability: inspects the TypeScript/JS AST call graph for tainted dataflows reaching sensitive sinks (SQL, command exec, path traversal, SSRF, DOM XSS)
- secret_scan: greps project source files for hardcoded secrets, tokens, passwords, and API keys
- gitleaks: runs Gitleaks secret scanner across the project repository
- checkov: runs Checkov Infrastructure-as-Code (Docker, K8s, Terraform) security checks

Dependency Vulnerability Scanners:
- osv-api: queries OSV.dev advisory database for vulnerable dependencies
- npm-audit: runs npm audit against the project's lockfile
- osv-scanner: runs OSV-Scanner binary over project dependencies
- trivy: runs Trivy vulnerability scanner over the dependency tree

Dynamic Endpoint & Web Probes:
- auth_probe: tests non-public HTTP endpoints without authentication headers (skipping public metadata, empty/anonymous guest responses, and SPA HTML fallbacks)
- sqli_probe: sends safe non-destructive syntax checks to parameterized/query endpoints to detect unhandled 500s or DB error leakage
- security_headers_probe: audits HTTP response headers, CORS policy, cookie flags, and disclosure headers across homepage and API routes
- sensitive_exposure_probe: checks common accidental exposure paths (/.env, /.git/HEAD, /ftp, /swagger.json, /metrics, debug/config endpoints) ignoring SPA fallbacks
- cors_probe: tests benign Origin headers (https://evil.example, null) for arbitrary Origin reflection, null origin trust, and wildcard CORS with credentials
- http_methods_probe: sends safe OPTIONS requests to inspect Allow and Access-Control-Allow-Methods headers for risky advertised HTTP methods (TRACE, TRACK, CONNECT, unexpected write methods)
- graphql_introspection_probe: checks /graphql (and discovered GraphQL paths) with a benign read-only introspection query, reporting exposed type count only
- client_security_probe: passively audits homepage HTML and small same-origin JS bundles for missing Subresource Integrity (SRI), exposed .js.map source maps, and debug/TODO markers
- error_handling_probe: checks benign nonexistent /api and /rest routes for verbose stack traces, filesystem path leaks, framework leaks, or unhandled 500 responses
- schemathesis: runs Schemathesis OpenAPI schema fuzzing against the API
- nuclei: runs Nuclei DAST vulnerability templates against the target web app
"""


def plan_scope_investigation(
    scope: str,
    context: dict,
    available: list[str],
    memories: list[dict] | None = None,
) -> tuple[list[str], str]:
    """Ask the CyberSec Agent LLM which tools from the full arsenal to run for the user's scope.
    Returns (chosen_tools, reason)."""
    endpoints_summary = ", ".join(
        f"{e['method']} {e['path']}" for e in (context.get("endpoints") or [])[:25]
    ) or "none discovered"
    target_url = context.get("target_url") or "not connected"
    project_name = context.get("project_name") or "unknown"

    mem_lines = []
    for m in (memories or [])[:10]:
        mem_lines.append(f"- {m.get('content', '')}")
    mem_block = ("\nRelevant prior memories:\n" + "\n".join(mem_lines) + "\n") if mem_lines else ""

    prompt = (
        f"{FULL_ARSENAL_MENU}{mem_block}\n"
        f"Project: {project_name}\n"
        f"Connected target URL: {target_url}\n"
        f"Known endpoints: {endpoints_summary}\n"
        f"User security scope: {scope!r}\n\n"
        f"Available tools right now: {available}\n"
        'Reply with ONLY a JSON array of tool names from the available list to run to find vulnerabilities for this scope, e.g. ["ast_reachability", "auth_probe", "gitleaks"]. '
        "Select every relevant available tool; do not explain."
    )
    try:
        res = requests.post(
            OLLAMA_URL,
            json={"model": MODEL, "messages": [{"role": "user", "content": prompt}], "stream": False},
            timeout=60,
        )
        res.raise_for_status()
        content = res.json()["message"]["content"]
        names = json.loads(content[content.index("["): content.rindex("]") + 1])
        chosen = [n for n in names if isinstance(n, str) and n in available]
        if chosen:
            return chosen, f"llm: {MODEL}"
        return list(available), f"fallback: {MODEL} returned no valid tool names"
    except (requests.RequestException, KeyError, ValueError, json.JSONDecodeError) as e:
        print(f"[llm] could not get a scope decision ({e}), running all available tools")
        return list(available), f"fallback: model unreachable ({type(e).__name__})"


def suggest_endpoints_for_scope(scope: str, target_url: str) -> list[dict]:
    """When grounded discovery returns nothing, ask the LLM for unverified hints only (never hardcoded app routes)."""
    prompt = (
        f"Target web application URL: {target_url}\n"
        f"User security scope: {scope!r}\n\n"
        "List up to 8 likely HTTP endpoints (method + path) matching the scope.\n"
        'Reply with ONLY a JSON array of objects like [{"method": "GET", "path": "/api/items"}, {"method": "GET", "path": "/api/items/:id"}]. '
        "Do not explain."
    )
    try:
        res = requests.post(
            OLLAMA_URL,
            json={"model": MODEL, "messages": [{"role": "user", "content": prompt}], "stream": False},
            timeout=45,
        )
        res.raise_for_status()
        content = res.json()["message"]["content"]
        items = json.loads(content[content.index("["): content.rindex("]") + 1])
        eps = [
            {"method": str(x.get("method", "GET")).upper(), "path": str(x["path"]), "provenance": "llm_suggested", "verified": False}
            for x in items
            if isinstance(x, dict) and isinstance(x.get("path"), str) and x["path"].startswith("/")
        ]
        if eps:
            return eps[:8]
    except (requests.RequestException, KeyError, ValueError, json.JSONDecodeError):
        pass
    return []
