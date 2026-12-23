"""Endpoint probes: non-destructive defensive checks the orchestrator runs directly against
local loopback lab targets. Every probe returns a structured outcome dict:
  {
    "status": "finding" | "clean" | "not_applicable" | "error",
    "tool": str,
    "endpoint": str,
    "reason": str,          # present for clean / not_applicable / error
    "findings": list[dict], # each: tool, endpoint, severity, summary, evidence, remediation
    "evidence": dict,       # probe-level observations
  }
The real dependency/web/secret/IaC scanners (OSV, npm audit, Trivy, Nuclei, Schemathesis,
Gitleaks, Checkov) are run by the harness service via harness.py.
"""
from __future__ import annotations

import ipaddress
import os
import pathlib
import re
from urllib.parse import urlencode, urlparse

import requests

import discovery
import harness

SAMPLE_APP_URL = os.environ.get("TARGET_APP_URL", "http://127.0.0.1:3000").rstrip("/")
SAMPLE_APP_SRC = pathlib.Path(
    os.environ.get("TARGET_APP_SRC") or pathlib.Path(__file__).parent.parent.parent / "sample-app" / "src"
)

DB_ERROR_RE = re.compile(
    r"(SQLITE_ERROR|SequelizeDatabaseError|SQL syntax|syntax error at or near|"
    r"You have an error in your SQL|ORA-\d{5}|ODBC SQL Server Driver|"
    r"PostgreSQL.*ERROR|Unclosed quotation mark|mysql_fetch|pg_query)",
    re.I,
)

ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,40}\s*=\s*.+$", re.M)
DIR_LISTING_RE = re.compile(r"(?:listing directory|index of\s*/|<title>\s*(?:listing directory|index of))", re.I)

EXPOSURE_CHECKS: tuple[tuple[str, str, str, str], ...] = (
    ("/.env", "env_file", "high", "Environment file exposed over HTTP — remove from web root and rotate affected credentials."),
    ("/.git/HEAD", "git_metadata", "high", "Git metadata exposed over HTTP — block dotfiles at the web server / reverse proxy."),
    ("/ftp", "directory_listing", "medium", "Directory listing exposed at /ftp — disable autoindex and restrict access to downloadable files."),
    ("/metrics", "prometheus_metrics", "low", "Application metrics endpoint exposed without authentication — restrict to internal monitoring networks."),
    ("/rest/admin/application-configuration", "app_configuration", "medium", "Application configuration JSON exposed without authentication — require admin auth and remove non-public config keys."),
    ("/swagger.json", "api_docs", "info", "OpenAPI/Swagger specification exposed publicly — confirm exposure is intentional for this environment."),
    ("/openapi.json", "api_docs", "info", "OpenAPI specification exposed publicly — confirm exposure is intentional for this environment."),
    ("/api-docs/swagger.json", "api_docs", "info", "Swagger JSON specification exposed publicly — confirm exposure is intentional for this environment."),
)

DEFAULT_QUERY_PARAM_CANDIDATES = {
    "search": "q",
    "filter": "filter",
    "query": "q",
    "find": "q",
    "lookup": "q",
}


def _require_loopback(url: str) -> None:
    """Active probes may only hit this machine, never a third-party or production host."""
    host = urlparse(url).hostname or ""
    try:
        ok = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        ok = False
    if not ok:
        raise SystemExit(
            f"refusing to probe {url}: TARGET_APP_URL must be a loopback address (127.0.0.1, ::1, localhost)"
        )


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


def _loopback_get(url: str, *, timeout: int = 3, allow_redirects: bool = True) -> requests.Response:
    """Loopback probes must bypass system HTTP proxies (HTTP_PROXY/HTTPS_PROXY)."""
    with requests.Session() as sess:
        sess.trust_env = False
        return sess.get(url, timeout=timeout, allow_redirects=allow_redirects)


def _loopback_request(
    method: str,
    url: str,
    *,
    timeout: int = 3,
    allow_redirects: bool = True,
    headers: dict[str, str] | None = None,
    json_body: dict | None = None,
) -> requests.Response:
    """Issue a single non-destructive loopback HTTP request bypassing system proxies."""
    with requests.Session() as sess:
        sess.trust_env = False
        return sess.request(
            method,
            url,
            timeout=timeout,
            allow_redirects=allow_redirects,
            headers=headers,
            json=json_body,
        )


def _loopback_get_capped(
    url: str,
    *,
    max_bytes: int = 1024 * 1024,
    timeout: int = 3,
    allow_redirects: bool = True,
) -> tuple[int, dict[str, str], bytes]:
    """GET a loopback URL while capping the bytes read into memory."""
    with requests.Session() as sess:
        sess.trust_env = False
        with sess.get(url, timeout=timeout, allow_redirects=allow_redirects, stream=True) as res:
            buf = bytearray()
            for chunk in res.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                remaining = max_bytes - len(buf)
                if remaining <= 0:
                    break
                buf.extend(chunk[:remaining])
            headers = {k.lower(): v for k, v in res.headers.items()}
            return res.status_code, headers, bytes(buf)


def _is_empty_guest_json(data: object) -> bool:
    """True for empty or anonymous guest JSON payloads like {}, [], {"user":{}}, {"data":[]}.
    Preserves numeric 0 and boolean False since those can represent real account state."""
    if data is None or data == "":
        return True
    if isinstance(data, list):
        return len(data) == 0 or all(_is_empty_guest_json(item) for item in data)
    if isinstance(data, dict):
        if not data:
            return True
        if set(data.keys()) <= {"status", "data"} and "data" in data:
            status_val = data.get("status")
            if status_val in (None, "", "success", "ok") and _is_empty_guest_json(data["data"]):
                return True
        return all(_is_empty_guest_json(v) for v in data.values())
    return False


def _outcome(
    tool_name: str,
    endpoint: str,
    status: str,
    *,
    reason: str = "",
    findings: list[dict] | None = None,
    evidence: dict | None = None,
) -> dict:
    return {
        "status": status,
        "tool": tool_name,
        "endpoint": endpoint,
        "reason": reason,
        "findings": findings or [],
        "evidence": evidence or {},
    }


def _redacted_json_keys(res: requests.Response) -> list[str]:
    ctype = (res.headers.get("content-type") or "").lower()
    if "json" not in ctype:
        return []
    try:
        data = res.json()
    except ValueError:
        return []
    if isinstance(data, dict):
        return sorted(str(k) for k in list(data.keys())[:20])
    if isinstance(data, list):
        if data and isinstance(data[0], dict):
            return [f"[{len(data)} items] " + ",".join(sorted(str(k) for k in list(data[0].keys())[:10]))]
        return [f"[{len(data)} items]"]
    return [type(data).__name__]


def _safe_cookie_flags(res: requests.Response, is_https: bool) -> list[str]:
    """Inspect Set-Cookie attributes without ever recording cookie values."""
    issues = []
    raw_cookies = res.raw.headers.getlist("Set-Cookie") if getattr(res, "raw", None) and hasattr(res.raw.headers, "getlist") else []
    if not raw_cookies and "set-cookie" in {k.lower() for k in res.headers}:
        raw_cookies = [res.headers["Set-Cookie"]]
    for raw in raw_cookies:
        name = raw.split("=", 1)[0].strip() or "(unnamed)"
        attrs = raw.lower()
        missing = []
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if "samesite" not in attrs:
            missing.append("SameSite")
        if is_https and "secure" not in attrs:
            missing.append("Secure")
        if missing:
            issues.append(f"cookie '{name}' missing {', '.join(missing)}")
    return issues


@tool("auth_probe")
def auth_probe(
    endpoint: dict,
    target_url: str | None = None,
    *,
    home_signature: str | None = None,
) -> dict:
    """Check whether a non-public endpoint returns real data without auth headers.
    Skips public metadata endpoints and SPA HTML fallbacks to avoid false positives,
    and classifies version endpoints under admin paths as informational disclosure."""
    base_url = _resolve_target_url(target_url)
    method = str(endpoint.get("method", "GET")).upper()
    path = str(endpoint.get("path", "/"))
    provenance = endpoint.get("provenance", "unknown")

    # Never send blind state-changing mutations from a passive/lightweight probe.
    if method not in {"GET", "HEAD"}:
        return _outcome(
            "auth_probe",
            path,
            "not_applicable",
            reason=f"Skipped non-safe method {method} (read-only auth probe only).",
            evidence={"method": method, "provenance": provenance},
        )

    clean_path = path.split("?", 1)[0] or "/"
    is_public = discovery.is_public_metadata_path(clean_path)
    if is_public and not re.search(r"/(?:admin|internal|manage)/", clean_path, re.I):
        return _outcome(
            "auth_probe",
            path,
            "not_applicable",
            reason=f"{clean_path} is a public metadata/static endpoint.",
            evidence={"method": method, "classification": "public_metadata", "provenance": provenance},
        )

    probe_path = re.sub(r":id|\{[A-Za-z_][A-Za-z0-9_]*\}", "1", clean_path)
    try:
        res = _loopback_get(base_url + probe_path, timeout=3)
    except requests.RequestException as e:
        return _outcome("auth_probe", path, "error", reason=str(e))

    ctype = (res.headers.get("content-type") or "").lower()
    body_text = res.text if "text" in ctype or "json" in ctype else ""
    evidence = {
        "method": method,
        "status": res.status_code,
        "contentType": ctype or None,
        "bodyBytes": len(res.content),
        "provenance": provenance,
        "jsonKeys": _redacted_json_keys(res),
    }

    if res.status_code in {401, 403}:
        return _outcome(
            "auth_probe",
            path,
            "clean",
            reason=f"{method} {probe_path} rejected unauthenticated request ({res.status_code}).",
            evidence=evidence,
        )
    if res.status_code == 404 or res.status_code >= 500 or res.status_code != 200:
        return _outcome(
            "auth_probe",
            path,
            "not_applicable" if res.status_code == 404 else "clean",
            reason=f"{method} {probe_path} returned HTTP {res.status_code}.",
            evidence=evidence,
        )

    # SPA fallback guard: Angular/React dev/prod servers return index.html (200) for unknown paths.
    if discovery.is_spa_fallback(ctype, body_text, probe_path, home_signature):
        return _outcome(
            "auth_probe",
            path,
            "not_applicable",
            reason=f"{probe_path} returned SPA HTML fallback (200 text/html), not an API response.",
            evidence={**evidence, "spaFallback": True},
        )

    # Version disclosure under an admin path is info-level disclosure, NOT broken authentication.
    if is_public and re.search(r"/(?:admin|internal|manage)/", clean_path, re.I):
        keys = evidence["jsonKeys"]
        if keys == ["version"] or "version" in clean_path.lower():
            return _outcome(
                "auth_probe",
                path,
                "finding",
                findings=[
                    {
                        "tool": "auth_probe",
                        "endpoint": path,
                        "severity": "info",
                        "summary": f"Version information disclosed without auth at {method} {clean_path}",
                        "evidence": {**evidence, "issueType": "version_disclosure"},
                        "remediation": "Restrict admin-prefixed metadata routes or omit exact version strings if unnecessary.",
                    }
                ],
                evidence=evidence,
            )
        return _outcome(
            "auth_probe",
            path,
            "not_applicable",
            reason=f"{clean_path} is public metadata.",
            evidence=evidence,
        )

    # Only flag unauthenticated 200s returning structured JSON/data on non-public API/admin paths.
    if "json" not in ctype:
        return _outcome(
            "auth_probe",
            path,
            "not_applicable",
            reason=f"{probe_path} returned non-JSON content ({ctype or 'unknown'}).",
            evidence=evidence,
        )

    # Suppress empty/anonymous guest JSON responses (e.g. {}, [], {"user":{}}, {"data":[]}).
    if len(res.content) <= 256:
        try:
            payload = res.json()
        except ValueError:
            payload = object()
        if payload is not None and _is_empty_guest_json(payload):
            return _outcome(
                "auth_probe",
                path,
                "clean",
                reason="anonymous/empty guest response",
                evidence={**evidence, "emptyGuestResponse": True},
            )
        if payload is None:
            return _outcome(
                "auth_probe",
                path,
                "clean",
                reason="anonymous/empty guest response",
                evidence={**evidence, "emptyGuestResponse": True},
            )

    is_admin = bool(re.search(r"/(?:admin|internal|manage)/", clean_path, re.I))
    severity = "medium" if is_admin else "low"
    return _outcome(
        "auth_probe",
        path,
        "finding",
        findings=[
            {
                "tool": "auth_probe",
                "endpoint": path,
                "severity": severity,
                "summary": f"Unauthenticated {method} {clean_path} returned HTTP 200 JSON ({len(res.content)} bytes) — verify auth requirement",
                "evidence": {**evidence, "issueType": "unauthenticated_data_response"},
                "remediation": "Confirm whether this route should be public; if it exposes user/admin data, enforce server-side authentication and authorization.",
            }
        ],
        evidence=evidence,
    )


def _infer_query_params(endpoint: dict) -> list[str]:
    qparams = list(endpoint.get("queryParams") or [])
    path = str(endpoint.get("path", ""))
    if qparams:
        return qparams
    low = path.lower()
    for keyword, param in DEFAULT_QUERY_PARAM_CANDIDATES.items():
        if keyword in low:
            return [param]
    return []


@tool("sqli_probe")
def sqli_probe(
    endpoint: dict,
    target_url: str | None = None,
    *,
    home_signature: str | None = None,
) -> dict:
    """Non-destructive SQL error-handling check on loopback targets only.
    Returns not_applicable when an endpoint has no path or query parameter surface.
    Flags unhandled 500s or database error signatures without extracting data."""
    base_url = _resolve_target_url(target_url)
    method = str(endpoint.get("method", "GET")).upper()
    path = str(endpoint.get("path", "/"))
    clean_path = path.split("?", 1)[0] or "/"

    has_path_param = bool(":id" in clean_path or re.search(r"\{[A-Za-z_][A-Za-z0-9_]*\}", clean_path))
    qparams = _infer_query_params(endpoint)

    if method not in {"GET", "HEAD"}:
        return _outcome(
            "sqli_probe",
            path,
            "not_applicable",
            reason=f"Skipped non-safe method {method} (read-only defensive probe only).",
        )
    if not has_path_param and not qparams:
        return _outcome(
            "sqli_probe",
            path,
            "not_applicable",
            reason=f"No path or query parameter surface on {clean_path}.",
        )

    probe_requests: list[tuple[str, str]] = []
    if has_path_param:
        probe_path = re.sub(r":id|\{[A-Za-z_][A-Za-z0-9_]*\}", "1'", clean_path)
        probe_requests.append(("path_param", probe_path))
    if qparams:
        param = qparams[0]
        qs = urlencode({param: "'"})
        probe_requests.append((f"query:{param}", f"{clean_path}?{qs}"))

    findings = []
    last_evidence: dict = {}
    for surface, probe_rel in probe_requests:
        try:
            res = _loopback_get(base_url + probe_rel, timeout=3)
        except requests.RequestException as e:
            return _outcome("sqli_probe", path, "error", reason=f"{surface}: {e}")
        ctype = (res.headers.get("content-type") or "").lower()
        body_text = res.text[:8192] if ("text" in ctype or "json" in ctype or not ctype) else ""
        if discovery.is_spa_fallback(ctype, body_text, clean_path, home_signature):
            continue
        db_match = DB_ERROR_RE.search(body_text)
        ev = {
            "surface": surface,
            "probePath": probe_rel,
            "status": res.status_code,
            "contentType": ctype or None,
            "dbErrorSignature": db_match.group(1) if db_match else None,
            "provenance": endpoint.get("provenance", "unknown"),
        }
        last_evidence = ev
        if res.status_code == 500 or db_match:
            reason_bit = f"DB error signature ({db_match.group(1)})" if db_match else "HTTP 500 server error"
            findings.append(
                {
                    "tool": "sqli_probe",
                    "endpoint": path,
                    "severity": "high" if db_match else "medium",
                    "summary": f"Potential SQL handling flaw on {probe_rel}: {reason_bit}",
                    "evidence": ev,
                    "remediation": "Use parameterized queries / prepared statements and return generic 400/500 errors without database internals.",
                }
            )

    if findings:
        return _outcome("sqli_probe", path, "finding", findings=findings, evidence=last_evidence)
    if not last_evidence:
        return _outcome("sqli_probe", path, "not_applicable", reason=f"{clean_path} returned SPA HTML fallback.")
    return _outcome(
        "sqli_probe",
        path,
        "clean",
        reason=f"No 500 or DB error signature observed on {len(probe_requests)} non-destructive check(s).",
        evidence=last_evidence,
    )


def _audit_headers(url: str, path: str, res: requests.Response, is_api: bool) -> list[dict]:
    headers = {k.lower(): v for k, v in res.headers.items()}
    is_https = urlparse(url).scheme == "https"
    findings: list[dict] = []

    def add(severity: str, summary: str, issue_type: str, observed: dict, remediation: str):
        findings.append(
            {
                "tool": "security_headers_probe",
                "endpoint": path,
                "severity": severity,
                "summary": summary,
                "evidence": {"url": url, "status": res.status_code, "issueType": issue_type, "observed": observed},
                "remediation": remediation,
            }
        )

    # 1. MIME-sniffing protection
    xcto = headers.get("x-content-type-options", "")
    if xcto.lower().strip() != "nosniff":
        add(
            "low",
            f"Missing or weak X-Content-Type-Options on {path}",
            "missing_xcto",
            {"x-content-type-options": xcto or None},
            "Set `X-Content-Type-Options: nosniff` on all HTTP responses.",
        )

    # 2. Content-Security-Policy (checked independently of X-Frame-Options!)
    if not is_api and "content-security-policy" not in headers:
        add(
            "medium",
            f"Missing Content-Security-Policy header on {path}",
            "missing_csp",
            {"content-security-policy": None, "x-frame-options": headers.get("x-frame-options")},
            "Define a restrictive Content-Security-Policy (e.g., default-src 'self', script-src restrictions, frame-ancestors 'self').",
        )

    # 3. Clickjacking protection
    csp = headers.get("content-security-policy", "").lower()
    if not is_api and "x-frame-options" not in headers and "frame-ancestors" not in csp:
        add(
            "low",
            f"Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors) on {path}",
            "missing_frame_protection",
            {"x-frame-options": None, "cspFrameAncestors": False},
            "Set `X-Frame-Options: DENY` or `SAMEORIGIN`, and add CSP `frame-ancestors`.",
        )

    # 4. Referrer-Policy
    if "referrer-policy" not in headers:
        add(
            "low",
            f"Missing Referrer-Policy header on {path}",
            "missing_referrer_policy",
            {"referrer-policy": None},
            "Set `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer` for sensitive apps).",
        )

    # 5. Permissions-Policy & deprecated Feature-Policy
    if not is_api and "permissions-policy" not in headers:
        dep_fp = headers.get("feature-policy")
        add(
            "low",
            f"Missing Permissions-Policy header on {path}" + (" (uses deprecated Feature-Policy)" if dep_fp else ""),
            "missing_permissions_policy",
            {"permissions-policy": None, "feature-policy": dep_fp},
            "Replace deprecated `Feature-Policy` with `Permissions-Policy` disabling unused browser APIs.",
        )

    # 6. Wildcard CORS
    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*":
        add(
            "medium" if acac == "true" else "low",
            f"Permissive wildcard CORS (`Access-Control-Allow-Origin: *`) on {path}",
            "wildcard_cors",
            {"access-control-allow-origin": acao, "access-control-allow-credentials": acac or None},
            "Restrict CORS origins to an explicit allowlist instead of `*`, especially for API and authenticated endpoints.",
        )

    # 7. Technology / info disclosure headers
    for hdr, label in (("x-powered-by", "X-Powered-By"), ("server", "Server")):
        if hdr in headers and headers[hdr].strip():
            add(
                "info",
                f"Response exposes {label} header on {path}: {headers[hdr][:80]}",
                f"disclosed_{hdr}",
                {hdr: headers[hdr][:120]},
                f"Suppress or minimize the `{label}` response header to reduce fingerprinting.",
            )
    if "x-recruiting" in headers:
        add(
            "info",
            f"Non-standard header X-Recruiting disclosed on {path}",
            "non_standard_header",
            {"x-recruiting": headers["x-recruiting"][:120]},
            "Remove non-essential custom response headers in production if unintended.",
        )

    # 8. HSTS (HTTPS only — never false-positive on HTTP localhost!)
    if is_https and "strict-transport-security" not in headers:
        add(
            "low",
            f"Missing Strict-Transport-Security (HSTS) header on {path}",
            "missing_hsts",
            {"strict-transport-security": None},
            "Enable `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses.",
        )

    # 9. Cookie attributes (flags only, never cookie values)
    cookie_issues = _safe_cookie_flags(res, is_https)
    if cookie_issues:
        add(
            "medium",
            f"Cookie hardening issues on {path}: {'; '.join(cookie_issues)}",
            "insecure_cookie_flags",
            {"issues": cookie_issues},
            "Set `HttpOnly`, `SameSite=Lax|Strict`, and `Secure` (over HTTPS) on session cookies.",
        )

    return findings


@tool("security_headers_probe")
def security_headers_probe(
    target_url: str | None = None,
    *,
    paths: list[str] | None = None,
) -> dict:
    """Audit HTTP response headers, CORS policy, cookie flags, and disclosure headers across
    the homepage and optional API paths."""
    base_url = _resolve_target_url(target_url)
    check_paths = ["/"]
    for p in paths or []:
        clean = p.split("?", 1)[0] or "/"
        if clean not in check_paths and ":id" not in clean and "{" not in clean:
            check_paths.append(clean)
        if len(check_paths) >= 4:
            break

    all_findings: list[dict] = []
    seen_keys: set[tuple[str, str]] = set()
    checked: list[dict] = []
    errors: list[str] = []

    for p in check_paths:
        url = base_url + p
        try:
            res = _loopback_get(url, timeout=3)
        except requests.RequestException as e:
            errors.append(f"{p}: {e}")
            continue
        is_api = "json" in (res.headers.get("content-type") or "").lower() or discovery.is_api_like_path(p)
        checked.append({"path": p, "status": res.status_code, "isApi": is_api})
        for f in _audit_headers(url, p, res, is_api):
            issue_type = f["evidence"]["issueType"]
            # Deduplicate identical API/global headers on secondary paths except CORS/cookies/CSP.
            dedupe_key = (issue_type, p if issue_type in {"wildcard_cors", "insecure_cookie_flags", "missing_csp"} else "global")
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)
            all_findings.append(f)

    if not checked and errors:
        return _outcome("security_headers_probe", "/", "error", reason="; ".join(errors))
    if all_findings:
        return _outcome(
            "security_headers_probe",
            ", ".join(c["path"] for c in checked),
            "finding",
            findings=all_findings,
            evidence={"checkedPaths": checked, "findingCount": len(all_findings), "errors": errors},
        )
    return _outcome(
        "security_headers_probe",
        ", ".join(c["path"] for c in checked),
        "clean",
        reason="No HTTP header, CORS, or cookie hardening issues detected.",
        evidence={"checkedPaths": checked},
    )


@tool("sensitive_exposure_probe")
def sensitive_exposure_probe(
    target_url: str | None = None,
    *,
    home_signature: str | None = None,
) -> dict:
    """Safely check common accidental exposure paths (read-only GET, loopback only),
    requiring content-specific signatures and ignoring SPA 200 text/html fallbacks."""
    base_url = _resolve_target_url(target_url)
    findings: list[dict] = []
    checked: list[dict] = []
    errors: list[str] = []

    for path, kind, severity, remediation in EXPOSURE_CHECKS:
        try:
            res = _loopback_get(base_url + path, timeout=3, allow_redirects=False)
        except requests.RequestException as e:
            errors.append(f"{path}: {e}")
            continue

        ctype = (res.headers.get("content-type") or "").lower()
        body_text = res.text[:8192] if res.status_code == 200 else ""
        checked.append({"path": path, "status": res.status_code, "contentType": ctype or None})

        if res.status_code != 200:
            continue
        if discovery.is_spa_fallback(ctype, body_text, path, home_signature):
            continue

        matched = False
        detail_ev: dict = {"path": path, "status": 200, "contentType": ctype or None, "bodyBytes": len(res.content), "exposureKind": kind}

        if kind == "env_file":
            keys = [line.split("=", 1)[0].strip() for line in ENV_LINE_RE.findall(body_text)]
            if "text/html" not in ctype and len(keys) >= 1:
                matched = True
                detail_ev["envKeyCount"] = len(keys)
                detail_ev["envKeysSample"] = keys[:10]
        elif kind == "git_metadata":
            if body_text.strip().startswith("ref: refs/") or re.fullmatch(r"[0-9a-f]{40}", body_text.strip()):
                matched = True
        elif kind == "directory_listing":
            if DIR_LISTING_RE.search(body_text):
                matched = True
                # Count visible href links without scraping file contents.
                detail_ev["linkCount"] = len(re.findall(r"<a\s+href=", body_text, re.I))
        elif kind == "prometheus_metrics":
            if "# HELP " in body_text or "# TYPE " in body_text:
                matched = True
        elif kind == "app_configuration":
            if "json" in ctype:
                keys = _redacted_json_keys(res)
                if keys:
                    matched = True
                    detail_ev["jsonKeys"] = keys
        elif kind == "api_docs":
            if "json" in ctype:
                try:
                    data = res.json()
                    if isinstance(data, dict) and isinstance(data.get("paths"), dict):
                        matched = True
                        detail_ev["pathCount"] = len(data["paths"])
                except ValueError:
                    pass

        if matched:
            findings.append(
                {
                    "tool": "sensitive_exposure_probe",
                    "endpoint": path,
                    "severity": severity,
                    "summary": f"Exposed {kind.replace('_', ' ')} detected at GET {path}",
                    "evidence": detail_ev,
                    "remediation": remediation,
                }
            )

    if not checked and errors:
        return _outcome("sensitive_exposure_probe", "(exposure checks)", "error", reason="; ".join(errors))
    if findings:
        return _outcome(
            "sensitive_exposure_probe",
            ", ".join(f["endpoint"] for f in findings),
            "finding",
            findings=findings,
            evidence={"checkedPaths": len(checked), "findingCount": len(findings), "errors": errors},
        )
    return _outcome(
        "sensitive_exposure_probe",
        "(exposure checks)",
        "clean",
        reason=f"Checked {len(checked)} common exposure path(s); no confirmed exposures found.",
        evidence={"checkedPaths": len(checked), "errors": errors},
    )


@tool("cors_probe")
def cors_probe(
    target_url: str | None = None,
    *,
    paths: list[str] | None = None,
    home_signature: str | None = None,
) -> dict:
    """Non-destructive CORS policy probe using benign Origin headers (https://evil.example, null)
    on / and up to 3 grounded API endpoints. Detects arbitrary Origin reflection, null origin
    reflection, and wildcard Access-Control-Allow-Origin paired with Allow-Credentials: true."""
    base_url = _resolve_target_url(target_url)
    check_paths = ["/"]
    for p in paths or []:
        clean = p.split("?", 1)[0] or "/"
        if clean not in check_paths and ":id" not in clean and "{" not in clean:
            check_paths.append(clean)
        if len(check_paths) >= 4:
            break

    test_origins = ("https://evil.example", "null")
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    checked: list[dict] = []
    errors: list[str] = []

    for p in check_paths:
        url = base_url + p
        for origin in test_origins:
            try:
                res = _loopback_request("GET", url, timeout=3, headers={"Origin": origin})
            except requests.RequestException as e:
                errors.append(f"{p} ({origin}): {e}")
                continue
            headers = {k.lower(): v for k, v in res.headers.items()}
            ctype = headers.get("content-type", "").lower()
            body_text = res.text[:4096] if "text/html" in ctype else ""
            if p != "/" and discovery.is_spa_fallback(ctype, body_text, p, home_signature):
                checked.append({"path": p, "origin": origin, "status": res.status_code, "spaFallback": True})
                break

            acao = headers.get("access-control-allow-origin", "").strip()
            acac = headers.get("access-control-allow-credentials", "").strip().lower()
            vary = headers.get("vary", "").strip()
            checked.append({
                "path": p,
                "origin": origin,
                "status": res.status_code,
                "acao": acao or None,
                "acac": acac or None,
            })

            if not acao:
                continue

            ev = {
                "path": p,
                "status": res.status_code,
                "testedOrigin": origin,
                "accessControlAllowOrigin": acao,
                "accessControlAllowCredentials": acac or None,
                "vary": vary or None,
            }

            if acao == "*" and acac == "true":
                key = (p, "wildcard_cors_with_credentials")
                if key not in seen:
                    seen.add(key)
                    findings.append({
                        "tool": "cors_probe",
                        "endpoint": p,
                        "severity": "high",
                        "summary": f"CORS wildcard `*` paired with Allow-Credentials: true on {p}",
                        "evidence": {**ev, "issueType": "wildcard_cors_with_credentials"},
                        "remediation": "Never combine `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`. Replace `*` with an explicit trusted origin allowlist and set `Vary: Origin`.",
                    })
            elif origin == "https://evil.example" and acao.lower() == origin:
                issue = "reflected_origin_with_credentials" if acac == "true" else "reflected_origin"
                sev = "high" if acac == "true" else "medium"
                key = (p, issue)
                if key not in seen:
                    seen.add(key)
                    findings.append({
                        "tool": "cors_probe",
                        "endpoint": p,
                        "severity": sev,
                        "summary": f"Arbitrary Origin reflected in Access-Control-Allow-Origin on {p}" + (" with credentials allowed" if acac == "true" else ""),
                        "evidence": {**ev, "issueType": issue},
                        "remediation": "Validate the request `Origin` against a strict server-side allowlist instead of echoing it back, and always send `Vary: Origin`.",
                    })
            elif origin == "null" and acao.lower() == "null":
                issue = "null_origin_with_credentials" if acac == "true" else "null_origin_allowed"
                sev = "high" if acac == "true" else "medium"
                key = (p, issue)
                if key not in seen:
                    seen.add(key)
                    findings.append({
                        "tool": "cors_probe",
                        "endpoint": p,
                        "severity": sev,
                        "summary": f"CORS allows `null` Origin on {p}" + (" with credentials allowed" if acac == "true" else ""),
                        "evidence": {**ev, "issueType": issue},
                        "remediation": "Reject `Origin: null` in CORS configuration (sandboxed iframes and local files can send `null`) and allow only explicit HTTPS origins.",
                    })

    if not checked and errors:
        return _outcome("cors_probe", "/", "error", reason="; ".join(errors))
    if findings:
        return _outcome(
            "cors_probe",
            ", ".join(dict.fromkeys(f["endpoint"] for f in findings)),
            "finding",
            findings=findings,
            evidence={"checks": checked, "findingCount": len(findings), "errors": errors},
        )
    return _outcome(
        "cors_probe",
        ", ".join(check_paths),
        "clean",
        reason=f"Checked {len(check_paths)} path(s) with benign Origin headers; no origin reflection or credentialed wildcard CORS found.",
        evidence={"checks": checked, "errors": errors},
    )


RISKY_TRACE_METHODS = {"TRACE", "TRACK", "CONNECT"}
UNSAFE_WRITE_METHODS = {"PUT", "DELETE", "PATCH"}


@tool("http_methods_probe")
def http_methods_probe(
    target_url: str | None = None,
    *,
    paths: list[str] | None = None,
    home_signature: str | None = None,
) -> dict:
    """Send safe OPTIONS requests (never executing PUT/DELETE/PATCH/TRACE) on / and up to 4
    grounded API endpoints to inspect Allow and Access-Control-Allow-Methods headers."""
    base_url = _resolve_target_url(target_url)
    check_paths = ["/"]
    for p in paths or []:
        clean = p.split("?", 1)[0] or "/"
        if clean not in check_paths and ":id" not in clean and "{" not in clean:
            check_paths.append(clean)
        if len(check_paths) >= 5:
            break

    findings: list[dict] = []
    checked: list[dict] = []
    errors: list[str] = []

    for p in check_paths:
        url = base_url + p
        try:
            res = _loopback_request("OPTIONS", url, timeout=3)
        except requests.RequestException as e:
            errors.append(f"{p}: {e}")
            continue
        headers = {k.lower(): v for k, v in res.headers.items()}
        allow_raw = headers.get("allow", "")
        acam_raw = headers.get("access-control-allow-methods", "")
        ctype = headers.get("content-type", "").lower()
        body_text = res.text[:4096] if "text/html" in ctype else ""

        if p != "/" and not allow_raw and not acam_raw and discovery.is_spa_fallback(ctype, body_text, p, home_signature):
            checked.append({"path": p, "status": res.status_code, "spaFallback": True})
            continue

        methods_allow = sorted({m.strip().upper() for m in allow_raw.split(",") if m.strip()})
        methods_acam = sorted({m.strip().upper() for m in acam_raw.split(",") if m.strip()})
        advertised = sorted(set(methods_allow) | set(methods_acam))
        checked.append({
            "path": p,
            "status": res.status_code,
            "allow": methods_allow,
            "accessControlAllowMethods": methods_acam,
        })

        trace_hits = sorted(set(advertised) & RISKY_TRACE_METHODS)
        if trace_hits:
            findings.append({
                "tool": "http_methods_probe",
                "endpoint": p,
                "severity": "medium",
                "summary": f"OPTIONS {p} advertises risky HTTP method(s): {', '.join(trace_hits)}",
                "evidence": {
                    "path": p,
                    "status": res.status_code,
                    "issueType": "risky_http_method_advertised",
                    "riskyMethods": trace_hits,
                    "allow": methods_allow,
                    "accessControlAllowMethods": methods_acam,
                },
                "remediation": "Disable `TRACE`, `TRACK`, and `CONNECT` at the web server / reverse proxy to prevent Cross-Site Tracing and proxy abuse.",
            })

        write_hits = sorted(set(advertised) & UNSAFE_WRITE_METHODS)
        is_unexpected_write_route = (
            p == "/"
            or discovery.is_public_metadata_path(p)
            or bool(re.search(r"(?:search|filter|query|lookup|health|version|status|metrics|config|swagger|openapi|ftp)", p, re.I))
        )
        if write_hits and is_unexpected_write_route:
            findings.append({
                "tool": "http_methods_probe",
                "endpoint": p,
                "severity": "low",
                "summary": f"OPTIONS {p} advertises write method(s) ({', '.join(write_hits)}) on an unexpected/read-oriented route",
                "evidence": {
                    "path": p,
                    "status": res.status_code,
                    "issueType": "unsafe_method_advertised",
                    "writeMethods": write_hits,
                    "allow": methods_allow,
                    "accessControlAllowMethods": methods_acam,
                },
                "remediation": "Restrict `Allow` and `Access-Control-Allow-Methods` to the minimum HTTP methods actually required by each route.",
            })

    if not checked and errors:
        return _outcome("http_methods_probe", "/", "error", reason="; ".join(errors))
    if findings:
        return _outcome(
            "http_methods_probe",
            ", ".join(dict.fromkeys(f["endpoint"] for f in findings)),
            "finding",
            findings=findings,
            evidence={"checks": checked, "findingCount": len(findings), "errors": errors},
        )
    return _outcome(
        "http_methods_probe",
        ", ".join(check_paths),
        "clean",
        reason=f"Sent safe OPTIONS checks to {len(checked)} path(s); no risky advertised HTTP methods detected.",
        evidence={"checks": checked, "errors": errors},
    )


@tool("graphql_introspection_probe")
def graphql_introspection_probe(
    target_url: str | None = None,
    *,
    paths: list[str] | None = None,
    home_signature: str | None = None,
) -> dict:
    """Check /graphql (and any discovered GraphQL path) using a benign read-only introspection
    POST. Ignores SPA HTML fallbacks and reports type count only (no raw schema dump)."""
    base_url = _resolve_target_url(target_url)
    candidates = ["/graphql"]
    for p in paths or []:
        clean = p.split("?", 1)[0] or "/"
        if "graphql" in clean.lower() and clean not in candidates:
            candidates.append(clean)
        if len(candidates) >= 3:
            break

    findings: list[dict] = []
    checked: list[dict] = []
    graphql_seen = False
    errors: list[str] = []

    query_payload = {"query": "{ __schema { types { name } } }"}
    for p in candidates:
        try:
            res = _loopback_request(
                "POST",
                base_url + p,
                timeout=3,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                json_body=query_payload,
            )
        except requests.RequestException as e:
            errors.append(f"{p}: {e}")
            continue

        ctype = (res.headers.get("content-type") or "").lower()
        body_text = res.text[:8192] if ("text" in ctype or "json" in ctype) else ""
        if discovery.is_spa_fallback(ctype, body_text, p, home_signature):
            checked.append({"path": p, "status": res.status_code, "spaFallback": True})
            continue
        if res.status_code != 200 or "json" not in ctype:
            checked.append({"path": p, "status": res.status_code, "contentType": ctype or None})
            continue

        try:
            data = res.json()
        except ValueError:
            checked.append({"path": p, "status": res.status_code, "invalidJson": True})
            continue
        if not isinstance(data, dict):
            continue

        schema_types = ((data.get("data") or {}).get("__schema") or {}).get("types")
        if isinstance(schema_types, list):
            graphql_seen = True
            type_count = len(schema_types)
            custom_count = sum(
                1 for t in schema_types
                if isinstance(t, dict) and not str(t.get("name", "")).startswith("__")
            )
            severity = "medium" if custom_count > 0 else "low"
            ev = {
                "path": p,
                "status": 200,
                "issueType": "graphql_introspection_enabled",
                "typeCount": type_count,
                "customTypeCount": custom_count,
            }
            checked.append(ev)
            findings.append({
                "tool": "graphql_introspection_probe",
                "endpoint": p,
                "severity": severity,
                "summary": f"Unauthenticated GraphQL introspection enabled at POST {p} ({type_count} types exposed)",
                "evidence": ev,
                "remediation": "Disable GraphQL introspection in production (or restrict it to authenticated internal users) to limit schema reconnaissance.",
            })
        elif "errors" in data or "data" in data:
            graphql_seen = True
            checked.append({"path": p, "status": 200, "introspectionDisabled": True})

    if not checked and errors:
        return _outcome("graphql_introspection_probe", "/graphql", "error", reason="; ".join(errors))
    if findings:
        return _outcome(
            "graphql_introspection_probe",
            ", ".join(f["endpoint"] for f in findings),
            "finding",
            findings=findings,
            evidence={"checks": checked, "findingCount": len(findings), "errors": errors},
        )
    if graphql_seen:
        return _outcome(
            "graphql_introspection_probe",
            ", ".join(candidates),
            "clean",
            reason="GraphQL endpoint responded but introspection is disabled or returned no schema.",
            evidence={"checks": checked, "errors": errors},
        )
    return _outcome(
        "graphql_introspection_probe",
        ", ".join(candidates),
        "not_applicable",
        reason="No GraphQL endpoint detected.",
        evidence={"checks": checked, "errors": errors},
    )


MAX_CLIENT_JS_BUNDLES = 3
MAX_CLIENT_JS_BYTES = 1024 * 1024
MAX_SOURCEMAP_BYTES = 512 * 1024
SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>", re.I)
LINK_TAG_RE = re.compile(r"<link\b([^>]*)>", re.I)
ATTR_SRC_RE = re.compile(r"""\bsrc\s*=\s*['"]([^'"]+)['"]""", re.I)
ATTR_HREF_RE = re.compile(r"""\bhref\s*=\s*['"]([^'"]+)['"]""", re.I)
ATTR_REL_RE = re.compile(r"""\brel\s*=\s*['"]([^'"]+)['"]""", re.I)
ATTR_INTEGRITY_RE = re.compile(r"""\bintegrity\s*=\s*['"][^'"]+['"]""", re.I)
SOURCEMAP_URL_RE = re.compile(r"(?://[#@]|/\*[#@])\s*sourceMappingURL\s*=\s*([^\s*]+)")
CLIENT_DEBUG_FLAG_RE = re.compile(r"""(?:["']debug["']|\bdebugMode|\bDEBUG_MODE)\s*[:=]\s*true\b""", re.I)
CLIENT_TODO_RE = re.compile(r"(?://|/\*)\s*(?:TODO|FIXME)\b")


def _same_origin_url(base_url: str, candidate_url: str) -> bool:
    b, c = urlparse(base_url), urlparse(candidate_url)
    return (b.scheme, b.hostname, b.port) == (c.scheme, c.hostname, c.port)


@tool("client_security_probe")
def client_security_probe(
    target_url: str | None = None,
    *,
    home_signature: str | None = None,
) -> dict:
    """Non-destructive static inspection of homepage HTML and up to 3 small same-origin JS
    bundles for missing Subresource Integrity (SRI), exposed .js.map source maps, and obvious
    debug/TODO markers. Never dumps source code or secrets."""
    from urllib.parse import urljoin

    base_url = _resolve_target_url(target_url)
    try:
        home_status, home_headers, home_bytes = _loopback_get_capped(base_url + "/", max_bytes=512 * 1024, timeout=3)
    except requests.RequestException as e:
        return _outcome("client_security_probe", "/", "error", reason=str(e))

    home_ctype = home_headers.get("content-type", "").lower()
    if home_status != 200 or "text/html" not in home_ctype:
        return _outcome(
            "client_security_probe",
            "/",
            "not_applicable",
            reason=f"Homepage returned HTTP {home_status} ({home_ctype or 'non-HTML'}); skipping static HTML/JS checks.",
            evidence={"status": home_status, "contentType": home_ctype or None},
        )

    html = home_bytes.decode("utf-8", errors="ignore")
    effective_sig = home_signature or discovery.home_body_signature(html)
    findings: list[dict] = []
    missing_sri: list[str] = []
    js_urls: list[str] = []

    for m in SCRIPT_TAG_RE.finditer(html):
        attrs = m.group(1)
        src_m = ATTR_SRC_RE.search(attrs)
        if not src_m:
            continue
        raw_src = src_m.group(1).strip()
        if raw_src.startswith(("data:", "javascript:")):
            continue
        abs_url = urljoin(base_url + "/", raw_src)
        parsed = urlparse(abs_url)
        if _same_origin_url(base_url, abs_url):
            if abs_url not in js_urls:
                js_urls.append(abs_url)
        elif parsed.scheme in {"http", "https"} and not ATTR_INTEGRITY_RE.search(attrs):
            missing_sri.append(f"script:{parsed.netloc}{parsed.path}")

    for m in LINK_TAG_RE.finditer(html):
        attrs = m.group(1)
        rel_m = ATTR_REL_RE.search(attrs)
        if not rel_m or "stylesheet" not in rel_m.group(1).lower():
            continue
        href_m = ATTR_HREF_RE.search(attrs)
        if not href_m:
            continue
        raw_href = href_m.group(1).strip()
        abs_url = urljoin(base_url + "/", raw_href)
        parsed = urlparse(abs_url)
        if not _same_origin_url(base_url, abs_url) and parsed.scheme in {"http", "https"} and not ATTR_INTEGRITY_RE.search(attrs):
            missing_sri.append(f"stylesheet:{parsed.netloc}{parsed.path}")

    if missing_sri:
        findings.append({
            "tool": "client_security_probe",
            "endpoint": "/",
            "severity": "low",
            "summary": f"{len(missing_sri)} external script/stylesheet resource(s) loaded without Subresource Integrity (integrity attribute)",
            "evidence": {
                "issueType": "missing_sri",
                "count": len(missing_sri),
                "resources": sorted(set(missing_sri))[:20],
            },
            "remediation": "Add Subresource Integrity (`integrity` hash) and `crossorigin=\"anonymous\"` attributes to external scripts and stylesheets, or self-host trusted assets.",
        })

    bundles_scanned = 0
    for js_url in js_urls[:MAX_CLIENT_JS_BUNDLES]:
        js_path = urlparse(js_url).path or "/"
        try:
            js_status, js_headers, js_bytes = _loopback_get_capped(js_url, max_bytes=MAX_CLIENT_JS_BYTES, timeout=3)
        except requests.RequestException:
            continue
        if js_status != 200:
            continue
        js_ctype = js_headers.get("content-type", "").lower()
        if discovery.is_spa_fallback(js_ctype, js_bytes[:4096].decode("utf-8", errors="ignore"), js_path, effective_sig):
            continue
        bundles_scanned += 1
        js_text = js_bytes.decode("utf-8", errors="ignore")

        # 1. Source map reference + live exposure verification.
        sm_match = SOURCEMAP_URL_RE.search(js_text)
        sm_candidates: list[str] = []
        if sm_match:
            ref = sm_match.group(1).strip()
            if not ref.startswith("data:"):
                sm_abs = urljoin(js_url, ref)
                if _same_origin_url(base_url, sm_abs):
                    sm_candidates.append(sm_abs)
        default_map = js_url + ".map"
        if default_map not in sm_candidates and _same_origin_url(base_url, default_map):
            sm_candidates.append(default_map)

        exposed_map_found = False
        for map_url in sm_candidates[:2]:
            map_path = urlparse(map_url).path or "/"
            try:
                ms, mh, mb = _loopback_get_capped(map_url, max_bytes=MAX_SOURCEMAP_BYTES, timeout=3)
            except requests.RequestException:
                continue
            if ms != 200:
                continue
            m_ctype = mh.get("content-type", "").lower()
            m_text = mb.decode("utf-8", errors="ignore")
            if discovery.is_spa_fallback(m_ctype, m_text[:4096], map_path, effective_sig):
                continue
            # Require real JSON source map containing a "mappings" key (string).
            if '"mappings"' not in m_text and "'mappings'" not in m_text:
                continue
            try:
                import json as _json
                map_obj = _json.loads(m_text)
                is_real_map = isinstance(map_obj, dict) and isinstance(map_obj.get("mappings"), str)
                has_sources_content = bool(isinstance(map_obj, dict) and map_obj.get("sourcesContent"))
            except ValueError:
                # Truncated large source map starting with valid JSON header + "mappings"
                is_real_map = m_text.lstrip().startswith("{") and '"version"' in m_text[:200] and '"mappings"' in m_text
                has_sources_content = '"sourcesContent"' in m_text
            if is_real_map:
                exposed_map_found = True
                findings.append({
                    "tool": "client_security_probe",
                    "endpoint": map_path,
                    "severity": "low",
                    "summary": f"Source map exposed publicly at GET {map_path}",
                    "evidence": {
                        "issueType": "exposed_source_map",
                        "mapPath": map_path,
                        "status": 200,
                        "bodyBytes": len(mb),
                        "hasMappings": True,
                        "hasSourcesContent": has_sources_content,
                    },
                    "remediation": "Remove `.js.map` files from publicly served static directories or restrict access to internal error-tracking tools.",
                })
                break

        if sm_match and not exposed_map_found:
            findings.append({
                "tool": "client_security_probe",
                "endpoint": js_path,
                "severity": "info",
                "summary": f"Bundle {js_path} includes a sourceMappingURL directive",
                "evidence": {
                    "issueType": "source_map_reference",
                    "bundle": js_path,
                    "isInlineDataUrl": sm_match.group(1).strip().startswith("data:"),
                },
                "remediation": "Strip `sourceMappingURL` comments from production client bundles if source maps are not intended to be referenced.",
            })

        # 2. Obvious debug flags / TODO markers (counts only — never dump code or comments).
        debug_hits = len(CLIENT_DEBUG_FLAG_RE.findall(js_text))
        todo_hits = len(CLIENT_TODO_RE.findall(js_text))
        if debug_hits or todo_hits:
            findings.append({
                "tool": "client_security_probe",
                "endpoint": js_path,
                "severity": "info",
                "summary": f"Client bundle {js_path} contains {debug_hits} debug-mode flag(s) and {todo_hits} TODO/FIXME marker(s)",
                "evidence": {
                    "issueType": "client_debug_or_todo_marker",
                    "bundle": js_path,
                    "debugFlagCount": debug_hits,
                    "todoCommentCount": todo_hits,
                },
                "remediation": "Build production bundles with debug flags disabled and development comments stripped.",
            })

    ev = {"bundlesScanned": bundles_scanned, "externalMissingSri": len(missing_sri), "findingCount": len(findings)}
    if findings:
        return _outcome(
            "client_security_probe",
            ", ".join(dict.fromkeys(f["endpoint"] for f in findings)),
            "finding",
            findings=findings,
            evidence=ev,
        )
    return _outcome(
        "client_security_probe",
        "/",
        "clean",
        reason=f"Audited homepage HTML and {bundles_scanned} same-origin JS bundle(s); no missing SRI, exposed source maps, or debug flags found.",
        evidence=ev,
    )


STACK_TRACE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("js_stack_frame", re.compile(r"\bat (?:Object|Function|Module|Array|Promise)\.")),
    ("node_modules_path", re.compile(r"node_modules[/\\]")),
    ("python_traceback", re.compile(r"Traceback \(most recent call last\)")),
    ("java_stack_trace", re.compile(r"Exception in thread ")),
    ("js_line_ref", re.compile(r"\.[cm]?js:\d+:\d+")),
    ("python_line_ref", re.compile(r'\.py", line \d+')),
)
FS_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_path", re.compile(r"[A-Za-z]:\\[A-Za-z0-9_.\-\\]{3,}")),
    ("linux_home_path", re.compile(r"/home/[A-Za-z0-9_.-]+/")),
    ("usr_src_path", re.compile(r"/usr/src/")),
    ("var_www_path", re.compile(r"/var/www/")),
    ("app_dir_path", re.compile(r"/app/[A-Za-z0-9_.-]+/")),
)
FRAMEWORK_LEAK_RE = re.compile(
    r"\b(Express|Werkzeug|Django|Flask|Spring Boot|Apache/\d+\.\d+|nginx/\d+\.\d+|PHP/\d+\.\d+|Node\.js v\d+)\b",
    re.I,
)
ERROR_PROBE_PATHS = (
    "/api/__harness_nonexistent_check__",
    "/rest/__harness_nonexistent_check__",
)


@tool("error_handling_probe")
def error_handling_probe(
    target_url: str | None = None,
    *,
    home_signature: str | None = None,
) -> dict:
    """Request benign nonexistent API/rest paths and inspect responses (ignoring SPA fallbacks)
    for verbose stack traces, filesystem path leaks, framework version leaks, or unhandled 500s."""
    base_url = _resolve_target_url(target_url)
    findings: list[dict] = []
    checked: list[dict] = []
    errors: list[str] = []
    spa_fallbacks = 0

    for p in ERROR_PROBE_PATHS:
        try:
            res = _loopback_get(base_url + p, timeout=3)
        except requests.RequestException as e:
            errors.append(f"{p}: {e}")
            continue
        headers = {k.lower(): v for k, v in res.headers.items()}
        ctype = headers.get("content-type", "").lower()
        body_text = res.text[:8192] if ("text" in ctype or "json" in ctype or not ctype) else ""

        if discovery.is_spa_fallback(ctype, body_text, p, home_signature):
            spa_fallbacks += 1
            checked.append({"path": p, "status": res.status_code, "spaFallback": True})
            continue

        stack_hits = [label for label, pat in STACK_TRACE_PATTERNS if pat.search(body_text)]
        path_hits = [label for label, pat in FS_PATH_PATTERNS if pat.search(body_text)]
        fw_match = FRAMEWORK_LEAK_RE.search(body_text)
        fw_label = fw_match.group(1) if fw_match else None
        is_5xx = res.status_code >= 500

        ev = {
            "path": p,
            "status": res.status_code,
            "contentType": ctype or None,
            "stackTraceIndicators": stack_hits,
            "filesystemPathCategories": path_hits,
            "frameworkLeak": fw_label,
            "unhandled5xx": is_5xx,
        }
        checked.append(ev)

        if stack_hits or path_hits:
            parts = []
            if stack_hits:
                parts.append(f"stack trace indicators ({', '.join(stack_hits)})")
            if path_hits:
                parts.append(f"filesystem path leaks ({', '.join(path_hits)})")
            findings.append({
                "tool": "error_handling_probe",
                "endpoint": p,
                "severity": "medium",
                "summary": f"Verbose error response on GET {p} (HTTP {res.status_code}): {'; '.join(parts)}",
                "evidence": {**ev, "issueType": "verbose_error_disclosure"},
                "remediation": "Configure global error handlers to return generic 404/500 responses without stack traces or server filesystem paths. Log full diagnostics only server-side.",
            })
        elif is_5xx:
            findings.append({
                "tool": "error_handling_probe",
                "endpoint": p,
                "severity": "low",
                "summary": f"Unhandled HTTP {res.status_code} on nonexistent route GET {p}",
                "evidence": {**ev, "issueType": "unhandled_server_error"},
                "remediation": "Return HTTP 404 for unknown API routes and handle unexpected exceptions with a generic JSON/text error body.",
            })
        elif fw_label:
            findings.append({
                "tool": "error_handling_probe",
                "endpoint": p,
                "severity": "info",
                "summary": f"Error response on GET {p} discloses framework/runtime identifier ({fw_label})",
                "evidence": {**ev, "issueType": "framework_error_leak"},
                "remediation": "Customize default error pages/responses so framework names and version strings are not exposed to clients.",
            })

    if not checked and errors:
        return _outcome("error_handling_probe", "(error paths)", "error", reason="; ".join(errors))
    if findings:
        return _outcome(
            "error_handling_probe",
            ", ".join(dict.fromkeys(f["endpoint"] for f in findings)),
            "finding",
            findings=findings,
            evidence={"checks": checked, "spaFallbackCount": spa_fallbacks, "findingCount": len(findings), "errors": errors},
        )
    return _outcome(
        "error_handling_probe",
        ", ".join(ERROR_PROBE_PATHS),
        "clean",
        reason=f"Checked {len(checked)} nonexistent route(s); no stack traces, path leaks, framework leaks, or unhandled 500s detected.",
        evidence={"checks": checked, "spaFallbackCount": spa_fallbacks, "errors": errors},
    )


@tool("secret_scan")
def secret_scan(endpoint: dict, source_root: str | pathlib.Path | None = None) -> dict:
    """Grep the source tree for hardcoded-secret-shaped string literals."""
    src_dir = pathlib.Path(source_root) if source_root else SAMPLE_APP_SRC
    path = endpoint.get("path", "(source)")
    if not src_dir.exists():
        return _outcome("secret_scan", path, "not_applicable", reason=f"Source root does not exist: {src_dir}")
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
        return _outcome("secret_scan", path, "clean", reason="No hardcoded-secret-shaped strings found.")
    return _outcome(
        "secret_scan",
        path,
        "finding",
        findings=[
            {
                "tool": "secret_scan",
                "endpoint": path,
                "severity": "medium",
                "summary": f"{len(hits)} hardcoded-secret-shaped string(s) found in source",
                "evidence": {"locations": hits[:50]},
                "remediation": "Move hardcoded secrets to environment variables or a secret manager and rotate exposed credentials.",
            }
        ],
        evidence={"hitCount": len(hits)},
    )


def run_dependency_scanners(project_id: str, tools: list[str]) -> tuple[dict, list[dict]]:
    """Ask the harness to run the given real scanners against the project's lockfile, then turn each
    advisory observation into a finding record."""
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
