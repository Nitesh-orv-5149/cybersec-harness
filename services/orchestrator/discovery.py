"""Grounded, non-destructive loopback route discovery and deterministic endpoint classification.

Replaces blind LLM route guessing as the primary input to probes:
1. Project AST graph endpoints (when a source project is attached).
2. Explicit paths mentioned in the user's scope.
3. OpenAPI / Swagger specs exposed on the local app.
4. Passive same-origin HTML links, form actions, and small JS bundle route references.

Every endpoint carries a `provenance` tag and deterministic `kind` so probes only run on
relevant surfaces and SPA HTML fallbacks are never mistaken for API/exposure findings.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from urllib.parse import parse_qs, urljoin, urlparse

import requests

MAX_JS_BUNDLES = 3
MAX_JS_BYTES = 2 * 1024 * 1024
MAX_DISCOVERED = 40
REQUEST_TIMEOUT = 3

OPENAPI_CANDIDATES = (
    "/openapi.json",
    "/swagger.json",
    "/api-docs/swagger.json",
    "/v3/api-docs",
)

PUBLIC_EXACT_PATHS = {
    "/",
    "/robots.txt",
    "/favicon.ico",
    "/sitemap.xml",
    "/health",
    "/healthz",
    "/ready",
    "/readyz",
    "/live",
    "/livez",
    "/ping",
    "/status",
    "/version",
    "/api/health",
    "/api/status",
    "/api/version",
    "/rest/admin/application-version",
}

PUBLIC_PATH_RE = re.compile(
    r"(?:^|/)(?:healthz?|readyz?|livez?|ping|version|application-version|robots\.txt|favicon\.ico|sitemap\.xml)$",
    re.I,
)
API_PREFIX_RE = re.compile(r"^/(?:api|rest|graphql|v\d+)(?:/|$)", re.I)
ADMIN_PATH_RE = re.compile(r"(?:^|/)(?:admin|manage|internal|debug|actuator|console)(?:/|$)", re.I)
SEARCH_PATH_RE = re.compile(r"(?:search|filter|query|find|lookup)", re.I)
DOCS_PATH_RE = re.compile(r"(?:openapi|swagger|api-docs|graphql)", re.I)
SENSITIVE_FILE_RE = re.compile(r"(?:^|/\.)(?:env|git)(?:/|$)", re.I)
STATIC_ASSET_RE = re.compile(r"\.(?:css|js|mjs|map|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|webp|mp4|webm)$", re.I)
SCOPE_PATH_RE = re.compile(r"(?<![A-Za-z0-9:/._-])(/[A-Za-z0-9_./:{}-]+(?:\?[A-Za-z0-9_=&%-]+)?)")
JS_ROUTE_RE = re.compile(
    r"""(?P<q>['"`])(/(?:api|rest|graphql|v[1-9])/[A-Za-z0-9_/:{}-]{2,80})(?P=q)"""
)
HREF_ACTION_RE = re.compile(r"""(?:href|action)\s*=\s*['"]([^'"]+)['"]""", re.I)
SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src\s*=\s*['"]([^'"]+)['"]""", re.I)

PROVENANCE_RANK = {
    "ast_graph": 4,
    "openapi": 3,
    "http_observed": 2,
    "user_scope": 1,
    "llm_suggested": 0,
}


def require_loopback(url: str) -> None:
    """Discovery may only hit this machine, never a third-party or production host."""
    host = urlparse(url).hostname or ""
    try:
        ok = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        ok = False
    if not ok:
        raise SystemExit(f"refusing to discover routes on {url}: target must be a loopback address")


def is_api_like_path(path: str) -> bool:
    clean = path.split("?", 1)[0]
    return bool(API_PREFIX_RE.search(clean) or SENSITIVE_FILE_RE.search(clean))


def is_public_metadata_path(path: str) -> bool:
    clean = path.split("?", 1)[0].rstrip("/") or "/"
    if clean.lower() in PUBLIC_EXACT_PATHS:
        return True
    return bool(PUBLIC_PATH_RE.search(clean))


def is_spa_fallback(
    content_type: str | None,
    body_text: str,
    path: str,
    home_signature: str | None = None,
) -> bool:
    """True when a route returned the SPA HTML shell instead of a real API/file response."""
    ctype = (content_type or "").lower()
    if "text/html" not in ctype:
        return False
    clean = path.split("?", 1)[0] or "/"
    if clean == "/":
        return False
    if home_signature and body_text:
        sig = hashlib.sha1(body_text[:4096].encode("utf-8", errors="replace")).hexdigest()[:16]
        if sig == home_signature:
            return True
    if is_api_like_path(clean) or clean.lower().endswith(".json"):
        return True
    return False


def home_body_signature(body_text: str) -> str:
    return hashlib.sha1(body_text[:4096].encode("utf-8", errors="replace")).hexdigest()[:16]


def classify_endpoint(method: str, path: str, query_params: list[str] | None = None) -> str:
    clean = path.split("?", 1)[0] or "/"
    params = list(query_params or [])
    if "?" in path:
        params.extend(parse_qs(path.split("?", 1)[1], keep_blank_values=True).keys())
    if is_public_metadata_path(clean):
        return "public_metadata"
    if DOCS_PATH_RE.search(clean):
        return "docs_spec"
    if ":id" in clean or re.search(r"\{[^}]+\}", clean):
        return "parameterized_read" if method.upper() == "GET" else "auth_sensitive"
    if params or SEARCH_PATH_RE.search(clean):
        return "search_query"
    if ADMIN_PATH_RE.search(clean):
        return "admin_data"
    if method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        return "auth_sensitive"
    if is_api_like_path(clean):
        return "api_collection"
    return "unknown"


def _normalize_endpoint(
    method: str,
    raw_path: str,
    provenance: str,
    *,
    query_params: list[str] | None = None,
    fingerprint: str | None = None,
    verified: bool = False,
) -> dict | None:
    if not raw_path.startswith("/") or raw_path.startswith("//"):
        return None
    parsed = urlparse(raw_path)
    clean_path = parsed.path or "/"
    if STATIC_ASSET_RE.search(clean_path):
        return None
    # Skip malformed regex fragments like "/api/"
    if clean_path != "/" and clean_path.endswith("/"):
        clean_path = clean_path.rstrip("/")
    if not clean_path.startswith("/") or len(clean_path) > 200:
        return None
    qparams = sorted({*(query_params or []), *parse_qs(parsed.query, keep_blank_values=True).keys()})
    m = (method or "GET").upper()
    entry: dict = {
        "method": m,
        "path": clean_path,
        "provenance": provenance,
        "kind": classify_endpoint(m, clean_path, qparams),
        "verified": verified or provenance in {"ast_graph", "openapi"},
    }
    if qparams:
        entry["queryParams"] = qparams
    if fingerprint:
        entry["fingerprint"] = fingerprint
    return entry


def extract_scope_paths(scope: str) -> list[dict]:
    found: list[dict] = []
    for match in SCOPE_PATH_RE.finditer(scope or ""):
        raw = match.group(1).rstrip(".,);:")
        # Avoid matching fragments like "/rest/admin" inside prose unless clearly a path
        if len(raw) < 2:
            continue
        entry = _normalize_endpoint("GET", raw, "user_scope")
        if entry:
            found.append(entry)
    return found


def _merge(target: dict[tuple[str, str], dict], entry: dict | None) -> None:
    if not entry:
        return
    key = (entry["method"], entry["path"])
    prev = target.get(key)
    if prev is None or PROVENANCE_RANK.get(entry["provenance"], 0) > PROVENANCE_RANK.get(prev["provenance"], 0):
        merged = dict(entry)
        if prev and prev.get("queryParams"):
            merged["queryParams"] = sorted({*prev["queryParams"], *merged.get("queryParams", [])})
        if prev and prev.get("verified"):
            merged["verified"] = True
        target[key] = merged
    elif entry.get("queryParams"):
        prev["queryParams"] = sorted({*prev.get("queryParams", []), *entry["queryParams"]})


def _same_origin(base_url: str, candidate_url: str) -> bool:
    b, c = urlparse(base_url), urlparse(candidate_url)
    return (b.scheme, b.hostname, b.port) == (c.scheme, c.hostname, c.port)


def discover_routes(
    target_url: str | None,
    scope: str,
    existing_endpoints: list[dict] | None = None,
    *,
    session: requests.Session | None = None,
) -> dict:
    """Return discovered endpoints, homepage metadata, and discovery diagnostics."""
    merged: dict[tuple[str, str], dict] = {}
    diagnostics: dict = {
        "openapiSpecs": [],
        "jsBundlesScanned": 0,
        "homeStatus": None,
        "homeSignature": None,
        "errors": [],
    }

    for ep in existing_endpoints or []:
        _merge(
            merged,
            _normalize_endpoint(
                ep.get("method", "GET"),
                str(ep.get("path", "")),
                ep.get("provenance", "ast_graph"),
                query_params=ep.get("queryParams"),
                fingerprint=ep.get("fingerprint"),
                verified=True,
            ),
        )

    for ep in extract_scope_paths(scope):
        _merge(merged, ep)

    if not target_url:
        return {"endpoints": list(merged.values()), "diagnostics": diagnostics}

    base_url = target_url.rstrip("/")
    require_loopback(base_url)
    http = session or requests.Session()
    if session is None:
        http.trust_env = False

    # 1. Probe OpenAPI / Swagger JSON specs.
    for spec_path in OPENAPI_CANDIDATES:
        try:
            res = http.get(base_url + spec_path, timeout=REQUEST_TIMEOUT)
            if res.status_code != 200:
                continue
            ctype = (res.headers.get("content-type") or "").lower()
            if "json" not in ctype:
                continue
            data = res.json()
            if not isinstance(data, dict) or not isinstance(data.get("paths"), dict):
                continue
            diagnostics["openapiSpecs"].append(spec_path)
            for path_tmpl, methods in list(data["paths"].items())[:MAX_DISCOVERED]:
                if not isinstance(methods, dict):
                    continue
                for method, spec in methods.items():
                    if method.lower() not in {"get", "post", "put", "patch", "delete", "head", "options"}:
                        continue
                    qparams = []
                    if isinstance(spec, dict):
                        for param in spec.get("parameters") or []:
                            if isinstance(param, dict) and param.get("in") == "query" and isinstance(param.get("name"), str):
                                qparams.append(param["name"])
                    _merge(merged, _normalize_endpoint(method, path_tmpl, "openapi", query_params=qparams, verified=True))
        except (requests.RequestException, ValueError) as e:
            diagnostics["errors"].append(f"openapi {spec_path}: {type(e).__name__}")

    # 2. Fetch homepage HTML and passively scan same-origin links + small JS bundles.
    try:
        home = http.get(base_url + "/", timeout=REQUEST_TIMEOUT)
        diagnostics["homeStatus"] = home.status_code
        home_ctype = (home.headers.get("content-type") or "").lower()
        if home.status_code == 200 and "text/html" in home_ctype:
            html = home.text
            diagnostics["homeSignature"] = home_body_signature(html)
            for raw_ref in HREF_ACTION_RE.findall(html):
                if raw_ref.startswith(("#", "mailto:", "javascript:", "data:")):
                    continue
                abs_url = urljoin(base_url + "/", raw_ref)
                if not _same_origin(base_url, abs_url):
                    continue
                parsed = urlparse(abs_url)
                if parsed.path and parsed.path != "/" and not STATIC_ASSET_RE.search(parsed.path):
                    _merge(merged, _normalize_endpoint("GET", parsed.path + (f"?{parsed.query}" if parsed.query else ""), "http_observed"))

            js_urls: list[str] = []
            for src in SCRIPT_SRC_RE.findall(html):
                abs_url = urljoin(base_url + "/", src)
                if _same_origin(base_url, abs_url) and abs_url not in js_urls:
                    js_urls.append(abs_url)
            for js_url in js_urls[:MAX_JS_BUNDLES]:
                try:
                    js_res = http.get(js_url, timeout=REQUEST_TIMEOUT, stream=True)
                    if js_res.status_code != 200:
                        continue
                    buf = bytearray()
                    for chunk in js_res.iter_content(chunk_size=65536):
                        buf.extend(chunk)
                        if len(buf) >= MAX_JS_BYTES:
                            break
                    text = buf.decode("utf-8", errors="ignore")
                    diagnostics["jsBundlesScanned"] += 1
                    for match in JS_ROUTE_RE.finditer(text):
                        if len(merged) >= MAX_DISCOVERED:
                            break
                        candidate = match.group(2)
                        if not candidate.startswith(("/api/", "/rest/", "/graphql", "/v")):
                            continue
                        # Drop template noise like "/api/${x}" or trailing punctuation
                        if "$" in candidate or "\\" in candidate or "{{" in candidate:
                            continue
                        # Skip truncated JS concatenation / template prefix fragments
                        # (e.g. "/rest/track-order/" + id, "/rest/admin" + path).
                        after = text[match.end():match.end() + 12].lstrip()
                        if after.startswith(("+", "${", "`", ".concat(")):
                            continue
                        if candidate.endswith(("/", ":", "-")):
                            continue
                        _merge(merged, _normalize_endpoint("GET", candidate, "http_observed"))
                except requests.RequestException as e:
                    diagnostics["errors"].append(f"js {urlparse(js_url).path}: {type(e).__name__}")
    except requests.RequestException as e:
        diagnostics["errors"].append(f"home /: {type(e).__name__}")

    # Cap output deterministically: prioritize higher-trust provenance and scope hits.
    scope_lower = (scope or "").lower()
    ordered = sorted(
        merged.values(),
        key=lambda e: (
            1 if e["path"].lower() in scope_lower else 0,
            PROVENANCE_RANK.get(e["provenance"], 0),
            1 if e["kind"] in {"parameterized_read", "search_query", "admin_data", "api_collection"} else 0,
            e["path"],
        ),
        reverse=True,
    )
    return {"endpoints": ordered[:MAX_DISCOVERED], "diagnostics": diagnostics}
