"""Endpoint probes: lightweight checks the orchestrator runs directly against the running
sample-app. These are not real scanners — they prove the per-endpoint orchestration wiring.
The real dependency-vulnerability scanners (OSV, npm audit, Trivy) are run by the harness
service via harness.run_dependency_scan, not from here.
"""
import ipaddress
import os
import re
import pathlib
from urllib.parse import urlparse
import requests

import harness

# Probe target and source tree; override with TARGET_APP_URL / TARGET_APP_SRC (e.g. Juice Shop on :3001).
SAMPLE_APP_URL = os.environ.get("TARGET_APP_URL", "http://127.0.0.1:3000").rstrip("/")
SAMPLE_APP_SRC = pathlib.Path(os.environ.get("TARGET_APP_SRC") or pathlib.Path(__file__).parent.parent.parent / "sample-app" / "src")


def _require_loopback(url: str) -> None:
    """Active probes may only hit this machine, never a third-party or production host."""
    host = urlparse(url).hostname or ""
    try:
        ok = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        ok = False
    if not ok:
        raise SystemExit(f"refusing to probe {url}: TARGET_APP_URL must be a loopback address (127.0.0.1, ::1, localhost)")


_require_loopback(SAMPLE_APP_URL)

TOOLS = {}


def tool(name):
    def register(fn):
        TOOLS[name] = fn
        return fn
    return register


def _resolve_target_url(target_url: str | None = None) -> str:
    url = (target_url or SAMPLE_APP_URL).rstrip("/")
    _require_loopback(url)
    return url


@tool("auth_probe")
def auth_probe(endpoint: dict, target_url: str | None = None) -> dict | None:
    """Request an endpoint without the x-demo-user auth header; flag if it still succeeds."""
    base_url = _resolve_target_url(target_url)
    method, path = endpoint["method"], endpoint["path"]
    probe_path = re.sub(r":id|\{id\}", "1", path)
    try:
        res = requests.request(method, base_url + probe_path, timeout=3)
    except requests.RequestException as e:
        return {"tool": "auth_probe", "endpoint": path, "error": str(e)}
    if res.status_code != 200:
        return None
    severity = "medium" if method != "GET" else "low"
    return {
        "tool": "auth_probe",
        "endpoint": path,
        "severity": severity,
        "summary": f"{method} {path} returned 200 with no auth header",
        "evidence": {"status": res.status_code, "method": method},
    }


@tool("sqli_probe")
def sqli_probe(endpoint: dict, target_url: str | None = None) -> dict | None:
    """Send a quote-breaking payload into a path param; flag an unhandled 500 (likely an
    unsanitized string reaching a query/parser), not a confirmed injection."""
    base_url = _resolve_target_url(target_url)
    path = endpoint["path"]
    if ":id" not in path and "{id}" not in path:
        return None
    probe_path = re.sub(r":id|\{id\}", "1' OR '1'='1", path)
    try:
        res = requests.get(base_url + probe_path, timeout=3)
    except requests.RequestException as e:
        return {"tool": "sqli_probe", "endpoint": path, "error": str(e)}
    if res.status_code != 500:
        return None
    return {
        "tool": "sqli_probe",
        "endpoint": path,
        "severity": "high",
        "summary": f"GET {probe_path} crashed with 500 — unsanitized input likely reaching a query",
        "evidence": {"status": res.status_code, "payload": probe_path},
    }


@tool("security_headers_probe")
def security_headers_probe(target_url: str | None = None) -> dict | None:
    """Inspect HTTP response headers on the target URL for missing hardening headers."""
    base_url = _resolve_target_url(target_url)
    try:
        res = requests.get(base_url + "/", timeout=3)
    except requests.RequestException as e:
        return {"tool": "security_headers_probe", "endpoint": "/", "error": str(e)}
    headers = {k.lower(): v for k, v in res.headers.items()}
    issues = []
    if "x-content-type-options" not in headers:
        issues.append("missing X-Content-Type-Options: nosniff")
    if "x-frame-options" not in headers and "content-security-policy" not in headers:
        issues.append("missing X-Frame-Options or CSP frame-ancestors")
    if "x-powered-by" in headers:
        issues.append(f"exposes X-Powered-By: {headers['x-powered-by']}")
    if not issues:
        return None
    return {
        "tool": "security_headers_probe",
        "endpoint": "/",
        "severity": "low",
        "summary": f"HTTP header hardening issues on {base_url}: {', '.join(issues)}",
        "evidence": {"url": base_url, "issues": issues},
    }


@tool("secret_scan")
def secret_scan(endpoint: dict, source_root: str | pathlib.Path | None = None) -> dict | None:
    """Grep the source tree for hardcoded-secret-shaped string literals."""
    src_dir = pathlib.Path(source_root) if source_root else SAMPLE_APP_SRC
    pattern = re.compile(r"(password|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"]{3,}['\"]", re.I)
    hits = []
    skip = {"node_modules", ".git", "build", "dist", "frontend", "test", "data", "coverage", ".angular", ".venv"}
    files = []
    for root, dirs, names in os.walk(src_dir):
        dirs[:] = [d for d in dirs if d not in skip]
        files += [pathlib.Path(root, n) for n in names if n.endswith((".js", ".ts", ".py", ".env"))]
    for f in files:
        try:
            lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines, start=1):
            if pattern.search(line):
                try:
                    rel = f.relative_to(src_dir)
                except ValueError:
                    rel = f
                hits.append(f"{rel}:{i}")
    if not hits:
        return None
    return {
        "tool": "secret_scan",
        "endpoint": endpoint.get("path", "(source)"),
        "severity": "medium",
        "summary": f"{len(hits)} hardcoded-secret-shaped string(s) found in source",
        "evidence": {"locations": hits[:50]},
    }


def run_dependency_scanners(project_id: str, tools: list[str]) -> tuple[dict, list[dict]]:
    """Ask the harness to run the given real scanners against the project's lockfile, then turn each
    advisory observation into a finding record. One scan may return many findings (one per advisory).
    The harness persists the full run in MongoDB; these records are the orchestrator's own memory copy."""
    result = harness.run_dependency_scan(project_id, tools)
    run, observations = result["run"], result.get("observations") or []
    findings = []
    for obs in observations:
        findings.append({
            "tool": obs.get("tool"),
            "endpoint": "(dependency)",
            "severity": obs.get("severity"),
            "summary": f"{obs.get('packageName')}@{obs.get('installedVersion')}: {obs.get('advisoryId')} ({obs.get('title') or 'no title'})",
            "evidence": {
                "advisoryId": obs.get("advisoryId"),
                "package": obs.get("packageName"),
                "installedVersion": obs.get("installedVersion"),
                "fixedVersions": obs.get("fixedVersions"),
                "url": obs.get("url"),
                "runId": run.get("_id"),
            },
        })
    return run, findings
