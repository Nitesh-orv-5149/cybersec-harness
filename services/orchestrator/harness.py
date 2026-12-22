"""Thin client for the harness service's HTTP API: project state, the live graph, and the real
dependency scanners (npm audit, OSV-Scanner, OSV.dev API, Trivy) the service runs and persists.

The orchestrator never runs those scanners itself — it asks the service to, so results land in the
same MongoDB as the graph and show up in the dashboard's Security view.
"""
import hashlib
import os
import time
import requests

HARNESS_HTTP = "http://127.0.0.1:4317"

DEPENDENCY_FILES = {"package.json", "package-lock.json", "npm-shrinkwrap.json"}


def _url(project_id: str | None, path: str) -> str:
    if project_id is None:
        return f"{HARNESS_HTTP}/api{path}"
    return f"{HARNESS_HTTP}/api/projects/{project_id}{path}"


def project_id(wanted: str | None = None, *, expected_name: str | None = None) -> str:
    response = requests.get(f"{HARNESS_HTTP}/api/projects", timeout=5)
    response.raise_for_status()
    projects = response.json()
    if expected_name is not None:
        projects = [p for p in projects if p.get("name") == expected_name]
    if not projects:
        raise RuntimeError("no project registered on the harness — is it monitoring sample-app?")
    # HARNESS_PROJECT picks one by id or name when the service monitors several (e.g. sample-app and juice-shop).
    wanted = wanted or os.environ.get("HARNESS_PROJECT")
    if not wanted:
        return projects[0]["id"]
    for p in projects:
        if p.get("id") == wanted:
            return p["id"]
    matches = [p["id"] for p in projects if p.get("name") == wanted]
    if len(matches) == 1:
        return matches[0]
    if matches:
        raise RuntimeError(f"Multiple projects are named {wanted!r}. Use one of these IDs: {', '.join(matches)}")
    raise RuntimeError(f"Project {wanted!r} is not registered. Available names: {[p.get('name') for p in projects]}")


def status(project_id: str) -> dict:
    return requests.get(_url(project_id, "/status"), timeout=5).json()


def project_graph(project_id: str) -> dict:
    response = requests.get(_url(project_id, "/graph"), timeout=5)
    response.raise_for_status()
    return response.json()


def changed_endpoints(project_id: str) -> list[dict]:
    """Endpoint nodes whose source file is in the harness's most recent change set."""
    graph_res = project_graph(project_id)
    changed_files = set(graph_res.get("lastChangedFiles") or [])
    graph = graph_res.get("graph")
    if not changed_files or not graph:
        return []
    hashes = {n["id"]: n.get("hash", "") for n in graph["nodes"]}
    out = {}  # endpoint id -> hashes of the endpoint node and its direct handler/middleware nodes
    for e in graph.get("edges", []):
        if e["source"].startswith("ep:"):
            out.setdefault(e["source"], []).append(hashes.get(e["target"], ""))
    return [
        {"method": n["meta"]["method"], "path": n["meta"]["path"],
         # changes whenever the endpoint's own code or its handler/middleware code changes
         "fingerprint": hashlib.sha1("|".join([n.get("hash", ""), *sorted(out.get(n["id"], []))]).encode()).hexdigest()[:12]}
        for n in graph["nodes"]
        if n.get("kind") == "endpoint" and n.get("loc", {}).get("file") in changed_files
    ]


def log_event(project_id: str | None, type: str, title: str, *, endpoint: str | None = None,
              tool: str | None = None, severity: str | None = None, detail: str | None = None,
              data: dict | None = None, required: bool = False) -> None:
    """Report one agent-activity event to the harness so it shows up in the dashboard's AI agent tab.
    Best-effort: a logging failure must never stop the investigation."""
    payload = {"type": type, "title": title, "endpoint": endpoint, "tool": tool,
               "severity": severity, "detail": detail, "data": data}
    try:
        requests.post(_url(project_id, "/agent/events"), json=payload, timeout=5).raise_for_status()
    except requests.RequestException as e:
        if required:
            raise
        print(f"[agent-log] could not report event ({e})")


def ready_scanners(project_id: str) -> list[dict]:
    """Dependency scanners the service reports as usable right now (installed, working, network allowed)."""
    scanners = requests.get(_url(project_id, "/security/scanners"), timeout=30).json()
    return [s for s in scanners if s.get("state") == "ready"]


def run_dependency_scan(project_id: str, tools: list[str], timeout_s: int = 300) -> dict:
    """Start a scan restricted to `tools`, wait for it to finish, and return {run, observations}."""
    res = requests.post(_url(project_id, "/security/dependency-scans"), json={"tools": tools, "trigger": "agent"}, timeout=10)
    if res.status_code != 202:
        raise RuntimeError(f"harness refused the scan (HTTP {res.status_code}): {res.text[:200]}")
    run_id = res.json()["runId"]
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        time.sleep(3)
        result = requests.get(_url(project_id, f"/security/dependency-scans/{run_id}"), timeout=10).json()
        if result["run"]["status"] != "running":
            return result
    raise RuntimeError(f"scan {run_id} still running after {timeout_s}s")


def all_endpoints(project_id: str) -> list[dict]:
    """Return all endpoint nodes from the project's live AST graph."""
    try:
        graph_res = project_graph(project_id)
    except requests.RequestException:
        return []
    graph = graph_res.get("graph")
    if not graph:
        return []
    hashes = {n["id"]: n.get("hash", "") for n in graph.get("nodes", [])}
    out: dict[str, list[str]] = {}
    for e in graph.get("edges", []):
        if e["source"].startswith("ep:"):
            out.setdefault(e["source"], []).append(hashes.get(e["target"], ""))
    return [
        {
            "method": n["meta"]["method"],
            "path": n["meta"]["path"],
            "file": n.get("loc", {}).get("file"),
            "fingerprint": hashlib.sha1("|".join([n.get("hash", ""), *sorted(out.get(n["id"], []))]).encode()).hexdigest()[:12],
        }
        for n in graph.get("nodes", [])
        if n.get("kind") == "endpoint" and n.get("meta")
    ]


def reachability_findings(project_id: str) -> list[dict]:
    """Fetch deterministic AST reachability findings for the project."""
    try:
        res = requests.get(_url(project_id, "/reachability"), timeout=15)
        res.raise_for_status()
        data = res.json()
        return data if isinstance(data, list) else []
    except requests.RequestException:
        return []


def ready_scan_kinds(project_id: str) -> list[dict]:
    """Return scan kinds (api, secrets, iac) with their tool readiness."""
    try:
        res = requests.get(_url(project_id, "/security/kinds"), timeout=20)
        res.raise_for_status()
        return res.json()
    except requests.RequestException:
        return []


def run_scan_kind(project_id: str, kind: str, *, confirm_active: bool = False, timeout_s: int = 300) -> dict:
    """Start a scan kind (api, secrets, iac), wait for completion, and return {run, observations}."""
    res = requests.post(
        _url(project_id, f"/security/kinds/{kind}/runs"),
        json={"confirmActive": confirm_active},
        timeout=15,
    )
    if res.status_code != 202:
        raise RuntimeError(f"harness refused {kind} scan (HTTP {res.status_code}): {res.text[:200]}")
    run_id = res.json()["runId"]
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        time.sleep(3)
        result = requests.get(_url(project_id, f"/security/runs/{run_id}"), timeout=15).json()
        if result.get("run", {}).get("status") != "running":
            return result
    raise RuntimeError(f"{kind} scan {run_id} still running after {timeout_s}s")


def web_overview(project_id: str) -> dict:
    """Fetch Nuclei web scanner readiness."""
    try:
        res = requests.get(_url(project_id, "/security/web"), timeout=20)
        res.raise_for_status()
        return res.json()
    except requests.RequestException:
        return {}


def run_web_scan(project_id: str, *, mode: str = "url", url: str | None = None, profile: str = "quick", timeout_s: int = 300) -> dict:
    """Start a Nuclei web scan, wait for completion, and return {run, observations, findings}."""
    payload: dict = {"mode": mode, "confirm": True, "profile": profile}
    if url:
        payload["url"] = url
    res = requests.post(_url(project_id, "/security/web/scans"), json=payload, timeout=15)
    if res.status_code != 202:
        raise RuntimeError(f"harness refused web scan (HTTP {res.status_code}): {res.text[:200]}")
    run_id = res.json()["runId"]
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        time.sleep(3)
        result = requests.get(_url(project_id, f"/security/web/scans/{run_id}"), timeout=15).json()
        if result.get("run", {}).get("status") != "running":
            return result
    raise RuntimeError(f"web scan {run_id} still running after {timeout_s}s")


def record_finding(
    project_id: str | None,
    title: str,
    severity: str,
    explanation: list[str],
    *,
    suggested_next_step: str | None = None,
    tool: str | None = None,
    endpoint: str | None = None,
    evidence: dict | None = None,
) -> None:
    """Persist an agent-discovered finding to the project's open findings list."""
    payload: dict = {
        "title": title,
        "severity": severity if severity in {"high", "medium", "low", "info"} else "medium",
        "explanation": explanation or [title],
    }
    if suggested_next_step:
        payload["suggestedNextStep"] = suggested_next_step
    if tool:
        payload["tool"] = tool
    if endpoint:
        payload["endpoint"] = endpoint
    if evidence:
        payload["evidence"] = evidence
    try:
        requests.post(_url(project_id, "/agent/findings"), json=payload, timeout=5).raise_for_status()
    except requests.RequestException as e:
        print(f"[agent-finding] could not record finding ({e})")
