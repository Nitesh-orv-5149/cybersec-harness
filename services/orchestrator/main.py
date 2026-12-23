"""Run a selected CyberSec Harness workflow on demand."""
import argparse
import json

import requests

import harness


# The legacy investigation workflow has no CLI or file-change entry point.
def available_tools(project_id: str) -> list[str]:
    """Endpoint probes are always runnable; dependency scanners only if the harness reports them ready."""
    from llm import DEPENDENCY_TOOLS, ENDPOINT_TOOLS

    ready = {s["tool"] for s in harness.ready_scanners(project_id)}
    return sorted(ENDPOINT_TOOLS) + sorted(DEPENDENCY_TOOLS & ready)


def investigate(project_id: str, endpoint: dict, available: list[str], run_deps: bool) -> None:
    import agent_memory
    import llm
    import tools
    from llm import DEPENDENCY_TOOLS, ENDPOINT_TOOLS

    ep = f"{endpoint['method']} {endpoint['path']}"
    print(f"\n=== change detected: {ep} ===")

    candidate_probe_tools = []
    skipped_clean = []
    for name in sorted(ENDPOINT_TOOLS & set(available)):
        key = f"{name}|{ep}"
        if agent_memory.already_clean(project_id, "endpoint", key, endpoint.get("fingerprint", "")):
            print(f"[{name}] already clean for {ep} (memory), skipping")
            skipped_clean.append(name)
            harness.log_event(project_id, "tool_result", f"{name}: skipped (memory: already clean, code unchanged)",
                              endpoint=ep, tool=name, data={"status": "skipped", "reason": "cached [clean] verdict"})
        else:
            candidate_probe_tools.append(name)
    available = [t for t in available if t not in (ENDPOINT_TOOLS - set(candidate_probe_tools))]

    run = agent_memory.start_run(project_id, f"Investigate {ep}", subject={"endpointPath": endpoint["path"]})
    memories = []
    for name in candidate_probe_tools:
        memories += [m for m in agent_memory.recall(project_id, "endpoint", f"{name}|{ep}") if m["content"].startswith("[finding]")]
    agent_memory.log_step(project_id, run["_id"], "memory_read", outputSummary=f"{len(memories)} finding memory(ies) recalled")

    mem_parts = []
    if memories:
        mem_parts.append(f"{len(memories)} past finding(s) recalled")
    if skipped_clean:
        mem_parts.append(f"{', '.join(skipped_clean)} pruned (already clean)")
    mem_title = " · ".join(mem_parts) if mem_parts else "checked prior observations (cold query)"
    harness.log_event(
        project_id,
        "memory",
        f"memory: {mem_title}",
        endpoint=ep,
        tool="memory",
        data={
            "action": "recall",
            "status": "hit" if (memories or skipped_clean) else "cold",
            "recalled": memories,
            "skippedClean": skipped_clean,
            "candidates": candidate_probe_tools,
        },
    )

    chosen, reason = llm.choose_tools(endpoint, available, memories)
    print(f"[llm] chose tools: {chosen} ({reason})")
    agent_memory.log_step(project_id, run["_id"], "decision", outputSummary=f"chose {chosen} ({reason})")
    harness.log_event(project_id, "decision", f"Chose {len(chosen)} tool(s) for {ep}",
                      endpoint=ep, detail=reason, data={"available": available, "chosen": chosen, "reason": reason})

    for name in [c for c in chosen if c in ENDPOINT_TOOLS]:
        key = f"{name}|{ep}"
        outcome = tools.TOOLS[name](endpoint)
        status = outcome.get("status")
        if status == "not_applicable":
            agent_memory.log_step(project_id, run["_id"], "tool_call", tool=name, status="skipped", outputSummary=outcome.get("reason") or "not applicable")
            harness.log_event(project_id, "tool_result", f"{name}: skipped ({outcome.get('reason')})", endpoint=ep, tool=name, data={"status": "skipped", **outcome})
            continue
        if status == "error":
            print(f"[{name}] error: {outcome.get('reason')}")
            agent_memory.log_step(project_id, run["_id"], "tool_call", tool=name, status="error", outputSummary=str(outcome.get("reason")))
            harness.log_event(project_id, "tool_result", f"{name}: error {outcome.get('reason')}", endpoint=ep, tool=name, data={"status": "error", **outcome})
            continue
        if status == "clean":
            print(f"[{name}] nothing found")
            agent_memory.remember(project_id, run["_id"], "endpoint", key, "clean", f"ran, nothing found @{endpoint.get('fingerprint', '')}", ttl_hours=24 * 7)
            agent_memory.log_step(project_id, run["_id"], "tool_call", tool=name, status="ok", outputSummary="clean")
            harness.log_event(project_id, "tool_result", f"{name}: nothing found",
                              endpoint=ep, tool=name,
                              data={"status": "clean", "memory": {"verdict": "clean", "ttl": "7d", "key": key}})
            continue
        for f in outcome.get("findings") or []:
            agent_memory.remember(project_id, run["_id"], "endpoint", key, "finding", f["summary"],
                                   confidence="medium", evidence=[{"kind": "event", "id": run["_id"]}])
            agent_memory.log_step(project_id, run["_id"], "tool_call", tool=name, status="ok", outputSummary=f["summary"])
            print(f"[{name}] FINDING: {f['summary']} (severity={f.get('severity')})")
            harness.log_event(project_id, "tool_result", f"{name}: {f['summary']}",
                              endpoint=ep, tool=name, severity=f.get("severity"),
                              data={"status": "finding", "memory": {"verdict": "finding", "confidence": "medium", "key": key}, **f})

    agent_memory.finish_run(project_id, run["_id"], "completed", summary=f"ran {chosen}")

    dep_tools = [c for c in chosen if c in DEPENDENCY_TOOLS]
    if dep_tools and not run_deps:
        print(f"[deps] {dep_tools} already scanned this change batch, skipping")
        return
    if dep_tools:
        print(f"[deps] running real scanners via harness: {dep_tools}")
        harness.log_event(project_id, "scan", f"Running real scanners: {', '.join(dep_tools)}",
                          endpoint=ep, data={"tools": dep_tools})
        try:
            scan_run, findings = tools.run_dependency_scanners(project_id, dep_tools)
        except Exception as e:
            print(f"[deps] scan failed: {e}")
            harness.log_event(project_id, "scan", f"Dependency scan failed: {e}",
                              tool=",".join(dep_tools), data={"status": "failed", "error": str(e)})
            return
        if scan_run["status"] != "completed":
            _, summary = harness.scan_report(scan_run, len(findings))
            harness.log_event(project_id, "scan", summary, data={"status": scan_run["status"], "scanRunId": scan_run["_id"]})
        elif not findings:
            print("[deps] no dependency vulnerabilities reported")
            harness.log_event(project_id, "scan", f"{', '.join(dep_tools)}: no dependency vulnerabilities",
                              data={"status": "clean", "tools": dep_tools})
        new = 0
        for f in findings:
            key = f"{f['tool']}|{f['evidence'].get('advisoryId')}"
            saved = {**f, "endpoint": f["evidence"].get("advisoryId")}
            scan_run_id = f["evidence"].get("runId")
            agent_memory.remember(project_id, run["_id"], "package", key, "finding", saved["summary"],
                                  evidence=[{"kind": "scan_run", "id": scan_run_id}] if scan_run_id else None)
            new += 1
            print(f"[{saved['tool']}] FINDING: {saved['summary']} (severity={saved.get('severity')})")
            harness.log_event(project_id, "tool_result", f"{saved['tool']}: {saved['summary']}",
                              tool=saved["tool"], severity=saved.get("severity"),
                              data={"status": "finding", **saved})
        if findings and new:
            harness.log_event(project_id, "scan", f"Dependency scan reported {new} new finding(s)",
                              data={"status": "findings", "new": new, "total": len(findings), "tools": dep_tools})


def _select_target_endpoints(endpoints: list[dict], scope: str) -> list[dict]:
    """Select endpoints deterministically: explicit scope matches first, then grounded routes."""
    scope_lower = (scope or "").lower()
    matched = [e for e in endpoints if e.get("path", "").lower() in scope_lower and e.get("path") != "/"]
    grounded = [e for e in endpoints if e.get("provenance") != "llm_suggested" and e.get("path") != "/"]
    if matched:
        # Keep explicit scope hits plus up to 10 additional grounded API routes if scope is broad.
        seen = {(e["method"], e["path"]) for e in matched}
        extras = [e for e in grounded if (e["method"], e["path"]) not in seen][:10]
        return matched + extras
    return grounded[:15] or [{"method": "GET", "path": "/", "provenance": "target_root", "kind": "public_metadata"}]


def find_issues(
    project_id: str | None,
    scope: str,
    target_url: str | None = None,
    run_id: str | None = None,
    session_id: str | None = None,
) -> int:
    import agent_memory
    import discovery
    import llm
    import tools
    from llm import DEPENDENCY_TOOLS

    status_info = harness.status(project_id) if project_id else {}
    project_name = status_info.get("name") or (target_url or "target-app")
    project_root = status_info.get("root")
    ast_endpoints = harness.all_endpoints(project_id) if project_id else []

    run = {"_id": run_id} if run_id else (
        agent_memory.start_run(project_id, f"Find issues: {scope}") if project_id else None
    )
    outcomes = {"ok": 0, "error": 0, "skipped": 0}
    missing_events = 0

    def _log_step(type_: str, **kw):
        nonlocal missing_events
        if type_ in {"tool_call", "error"}:
            outcomes[kw.get("status", "ok")] += 1
        if "outputSummary" in kw and isinstance(kw["outputSummary"], str):
            kw["outputSummary"] = kw["outputSummary"][:2000]
        if run and not agent_memory.log_step(project_id, run["_id"], type_, **kw):
            missing_events += 1

    def _activity(type_: str, title: str, **kw):
        harness.log_event(
            project_id,
            type_,
            title,
            run_id=run["_id"] if run else None,
            session_id=session_id,
            target_url=target_url,
            **kw,
        )

    def _persist_finding(f: dict):
        harness.record_finding(
            project_id,
            f["summary"],
            f.get("severity", "medium"),
            [f"Detected by {f['tool']} on {f.get('endpoint', '/')} ({project_name})."],
            suggested_next_step=f.get("remediation") or "Review the evidence and remediate the affected endpoint or code.",
            tool=f.get("tool"),
            endpoint=f.get("endpoint"),
            evidence=f.get("evidence"),
            run_id=run["_id"] if run else None,
            session_id=session_id,
            target_url=target_url,
        )

    def _record_probe_outcome(name: str, outcome: dict, ep_label: str | None = None) -> int:
        status = outcome.get("status", "error")
        label = ep_label or outcome.get("endpoint") or name
        findings = outcome.get("findings") or []
        if status == "not_applicable":
            reason = outcome.get("reason") or "not applicable"
            _log_step("tool_call", tool=name, status="skipped", input=outcome.get("evidence") or {}, outputSummary=f"{label}: {reason}")
            _activity("tool_result", f"{name}: skipped ({reason})", endpoint=label, tool=name, data={"status": "skipped", "reason": reason, **outcome.get("evidence", {})})
            return 0
        if status == "error":
            reason = outcome.get("reason") or "probe error"
            _log_step("tool_call", tool=name, status="error", input=outcome.get("evidence") or {}, outputSummary=f"{label}: {reason}")
            _activity("tool_result", f"{name}: error on {label}: {reason}", endpoint=label, tool=name, data={"status": "error", "error": reason})
            return 0
        if status == "clean":
            reason = outcome.get("reason") or "clean"
            _log_step("tool_call", tool=name, status="ok", input=outcome.get("evidence") or {}, outputSummary=f"{label}: {reason}")
            _activity("tool_result", f"{name}: clean on {label}", endpoint=label, tool=name, data={"status": "clean", **outcome.get("evidence", {})})
            return 0
        for f in findings:
            _log_step(
                "tool_call",
                tool=name,
                status="ok",
                input={"endpoint": f.get("endpoint"), "severity": f.get("severity"), "evidence": f.get("evidence") or {}},
                outputSummary=f["summary"],
            )
            _activity(
                "tool_result",
                f"{name}: {f['summary']}",
                endpoint=f.get("endpoint") or label,
                tool=name,
                severity=f.get("severity"),
                data={"status": "finding", **f},
            )
            _persist_finding(f)
        return len(findings)

    def _report_scan(tool: str, scan_run: dict, count: int):
        status, summary = harness.scan_report(scan_run, count)
        data = {"status": scan_run["status"], "scanRunId": scan_run["_id"], "count": count}
        _log_step("tool_call", tool=tool, status=status, input=data, outputSummary=summary)
        _activity("scan", f"{tool}: {summary}", tool=tool, data=data)

    _activity(
        "info",
        f"Starting security investigation for scope: {scope}",
        detail=f"Target URL: {target_url}" if target_url else f"Project: {project_name}",
        data={"scope": scope, "targetUrl": target_url, "sessionId": session_id},
    )

    # Discover ready tools and explicitly record unavailable ones (honest coverage reporting).
    available: list[str] = []
    unavailable: dict[str, str] = {}
    if project_id:
        available.extend(["ast_reachability", "secret_scan"])
    else:
        unavailable["ast_reachability"] = "no source project attached"
        unavailable["secret_scan"] = "no source project attached"
        unavailable["dependency_scanners"] = "no source project attached"
        unavailable["gitleaks"] = "no source project attached"
        unavailable["checkov"] = "no source project attached"
        unavailable["schemathesis"] = "no source project attached"
        unavailable["nuclei"] = "no source project attached"

    if target_url:
        available.extend([
            "security_headers_probe",
            "sensitive_exposure_probe",
            "cors_probe",
            "http_methods_probe",
            "graphql_introspection_probe",
            "client_security_probe",
            "error_handling_probe",
            "auth_probe",
            "sqli_probe",
        ])
    else:
        unavailable["security_headers_probe"] = "no target URL connected"
        unavailable["sensitive_exposure_probe"] = "no target URL connected"
        unavailable["cors_probe"] = "no target URL connected"
        unavailable["http_methods_probe"] = "no target URL connected"
        unavailable["graphql_introspection_probe"] = "no target URL connected"
        unavailable["client_security_probe"] = "no target URL connected"
        unavailable["error_handling_probe"] = "no target URL connected"
        unavailable["auth_probe"] = "no target URL connected"
        unavailable["sqli_probe"] = "no target URL connected"

    if project_id:
        try:
            dep_ready = {s["tool"] for s in harness.ready_scanners(project_id)}
            if dep_ready & DEPENDENCY_TOOLS:
                available.extend(sorted(DEPENDENCY_TOOLS & dep_ready))
            else:
                unavailable["dependency_scanners"] = "no ready dependency scanners reported"
        except Exception as e:
            unavailable["dependency_scanners"] = f"readiness error: {e}"
            _log_step("error", status="error", outputSummary=f"Could not read dependency tool readiness: {e}")

    scan_kind_map: dict[str, str] = {}
    if project_id:
        for kind_entry in harness.ready_scan_kinds(project_id):
            kind_id = kind_entry.get("id")
            for t in kind_entry.get("tools") or []:
                if t.get("state") == "ready":
                    if kind_id == "secrets":
                        available.append("gitleaks")
                        scan_kind_map["gitleaks"] = "secrets"
                    elif kind_id == "iac":
                        available.append("checkov")
                        scan_kind_map["checkov"] = "iac"
                    elif kind_id == "api" and status_info.get("config", {}).get("runApproved"):
                        available.append("schemathesis")
                        scan_kind_map["schemathesis"] = "api"

        web_info = harness.web_overview(project_id)
        if target_url and web_info.get("readiness", {}).get("state") == "ready":
            available.append("nuclei")
        elif target_url:
            unavailable["nuclei"] = web_info.get("readiness", {}).get("reason") or "nuclei not ready"

    available = list(dict.fromkeys(available))

    if project_id and run:
        memories = agent_memory.recall(project_id, "project", project_id)
        _log_step("memory_read", outputSummary=f"{len(memories)} memory(ies) recalled")
        _activity(
            "memory",
            f"memory: {len(memories)} prior memory(ies) recalled" if memories else "memory: cold start (no prior memories)",
            tool="memory",
            data={"action": "recall", "count": len(memories)},
        )
    else:
        memories = []

    # Grounded route discovery BEFORE any LLM planning.
    discovered = discovery.discover_routes(target_url, scope, existing_endpoints=ast_endpoints)
    endpoints = discovered["endpoints"]
    diag = discovered["diagnostics"]
    home_sig = diag.get("homeSignature")
    if endpoints:
        prov_counts: dict[str, int] = {}
        for ep in endpoints:
            prov_counts[ep["provenance"]] = prov_counts.get(ep["provenance"], 0) + 1
        disc_summary = (
            f"Grounded discovery found {len(endpoints)} route(s): "
            + ", ".join(f"{k}={v}" for k, v in sorted(prov_counts.items()))
        )
        _log_step(
            "observation",
            input={
                "routes": [
                    {"method": e["method"], "path": e["path"], "provenance": e["provenance"], "kind": e["kind"]}
                    for e in endpoints[:25]
                ],
                "diagnostics": {k: v for k, v in diag.items() if k != "homeSignature"},
            },
            outputSummary=disc_summary,
        )
        _activity("info", disc_summary, detail=", ".join(f"{e['method']} {e['path']}" for e in endpoints[:15]), data={"routes": endpoints[:25], "diagnostics": {k: v for k, v in diag.items() if k != "homeSignature"}})
    elif target_url:
        # Optional unverified hints only when grounded discovery found nothing — never auto-probed blindly.
        hints = llm.suggest_endpoints_for_scope(scope, target_url)
        if hints:
            summary = f"Grounded discovery found 0 routes; model suggested {len(hints)} unverified hint(s) (not auto-probed)."
            _log_step("observation", input={"unverifiedHints": hints}, outputSummary=summary)
            _activity("info", summary, detail=", ".join(f"{e['method']} {e['path']}" for e in hints), data={"unverifiedHints": hints})

    context = {
        "project_name": project_name,
        "target_url": target_url,
        "endpoints": endpoints,
    }
    chosen, reason = llm.plan_scope_investigation(scope, context, available, memories)
    # Deterministic guard: always include core non-destructive web probes when target_url is connected.
    if target_url:
        for core_probe in ("security_headers_probe", "sensitive_exposure_probe"):
            if core_probe in available and core_probe not in chosen:
                chosen.append(core_probe)

    _log_step(
        "decision",
        input={"available": available, "unavailable": unavailable, "chosen": chosen, "reason": reason},
        outputSummary=f"chose {chosen} ({reason}); {len(unavailable)} tool group(s) unavailable",
    )
    _activity(
        "decision",
        f"Agent selected {len(chosen)} tool(s) for scope",
        detail=f"{', '.join(chosen)} ({reason})",
        data={"available": available, "unavailable": unavailable, "chosen": chosen, "reason": reason},
    )

    total_findings = 0

    # 1. AST reachability
    if "ast_reachability" in chosen and project_id:
        reach = harness.reachability_findings(project_id)
        _log_step("tool_call", tool="ast_reachability", status="ok", outputSummary=f"{len(reach)} reachability finding(s)")
        _activity(
            "tool_result",
            f"ast_reachability: {len(reach)} tainted dataflow finding(s)" if reach else "ast_reachability: no tainted paths found",
            tool="ast_reachability",
            severity="high" if any(f.get("severity") == "high" for f in reach) else ("medium" if reach else "info"),
            data={"status": "finding" if reach else "clean", "count": len(reach)},
        )
        for rf in reach:
            _persist_finding({
                "tool": "ast_reachability",
                "endpoint": rf.get("endpoint") or rf.get("file") or "(graph)",
                "severity": rf.get("severity", "medium"),
                "summary": rf.get("title") or rf.get("summary") or "AST tainted reachability finding",
                "evidence": rf,
                "remediation": rf.get("remediation") or "Validate and sanitize untrusted inputs before reaching the sensitive sink.",
            })
        total_findings += len(reach)

    # 2. Source secret scan
    if "secret_scan" in chosen and project_id:
        outcome = tools.secret_scan({"path": "(source)"}, source_root=project_root)
        total_findings += _record_probe_outcome("secret_scan", outcome, "(source)")

    # 3. HTTP security headers probe (homepage + up to 3 grounded API routes)
    if "security_headers_probe" in chosen and target_url:
        header_paths = [
            e["path"]
            for e in endpoints
            if e.get("method", "GET") == "GET" and e.get("provenance") != "llm_suggested" and e.get("path") != "/"
        ][:3]
        outcome = tools.security_headers_probe(target_url=target_url, paths=header_paths)
        total_findings += _record_probe_outcome("security_headers_probe", outcome)

    # 4. Sensitive accidental exposure probe (non-destructive content-verified checks)
    if "sensitive_exposure_probe" in chosen and target_url:
        outcome = tools.sensitive_exposure_probe(target_url=target_url, home_signature=home_sig)
        total_findings += _record_probe_outcome("sensitive_exposure_probe", outcome)

    grounded_get_paths = [
        e["path"]
        for e in endpoints
        if e.get("method", "GET") == "GET" and e.get("provenance") != "llm_suggested" and e.get("path") != "/"
    ]

    # 4b. CORS misconfiguration probe (benign Origin headers)
    if "cors_probe" in chosen and target_url:
        outcome = tools.cors_probe(target_url=target_url, paths=grounded_get_paths[:3], home_signature=home_sig)
        total_findings += _record_probe_outcome("cors_probe", outcome)

    # 4c. Safe OPTIONS HTTP methods probe
    if "http_methods_probe" in chosen and target_url:
        outcome = tools.http_methods_probe(target_url=target_url, paths=grounded_get_paths[:4], home_signature=home_sig)
        total_findings += _record_probe_outcome("http_methods_probe", outcome)

    # 4d. GraphQL introspection probe (read-only)
    if "graphql_introspection_probe" in chosen and target_url:
        graphql_paths = [e["path"] for e in endpoints if "graphql" in e.get("path", "").lower()]
        outcome = tools.graphql_introspection_probe(target_url=target_url, paths=graphql_paths, home_signature=home_sig)
        total_findings += _record_probe_outcome("graphql_introspection_probe", outcome)

    # 4e. Client-side static security probe (SRI, source maps, debug/TODO markers)
    if "client_security_probe" in chosen and target_url:
        outcome = tools.client_security_probe(target_url=target_url, home_signature=home_sig)
        total_findings += _record_probe_outcome("client_security_probe", outcome)

    # 4f. Error handling disclosure probe (nonexistent API routes)
    if "error_handling_probe" in chosen and target_url:
        outcome = tools.error_handling_probe(target_url=target_url, home_signature=home_sig)
        total_findings += _record_probe_outcome("error_handling_probe", outcome)

    # 5. Grounded endpoint probes (auth_probe, sqli_probe)
    probe_tools = [t for t in chosen if t in {"auth_probe", "sqli_probe"}]
    if probe_tools and target_url:
        target_eps = _select_target_endpoints(endpoints, scope)
        for ep in target_eps:
            ep_label = f"{ep['method']} {ep['path']}"
            for name in probe_tools:
                outcome = tools.TOOLS[name](ep, target_url=target_url, home_signature=home_sig)
                total_findings += _record_probe_outcome(name, outcome, ep_label)

    # 6. Dependency scanners
    dep_tools = [t for t in chosen if t in DEPENDENCY_TOOLS]
    if dep_tools and project_id:
        _activity("scan", f"Running dependency scanners: {', '.join(dep_tools)}", data={"tools": dep_tools})
        try:
            scan_run, dep_findings = tools.run_dependency_scanners(project_id, dep_tools)
            total_findings += len(dep_findings)
            _report_scan(",".join(dep_tools), scan_run, len(dep_findings))
        except Exception as e:
            _log_step("tool_call", tool=",".join(dep_tools), status="error", outputSummary=str(e))
            _activity("scan", f"Dependency scan failed: {e}", data={"status": "failed", "error": str(e)})

    # 7. Other scan kinds (gitleaks, checkov, schemathesis)
    for tool_name, kind_id in scan_kind_map.items():
        if tool_name not in chosen or not project_id:
            continue
        _activity("scan", f"Running {tool_name} ({kind_id} scan)", tool=tool_name)
        try:
            result = harness.run_scan_kind(project_id, kind_id, confirm_active=(kind_id == "api"))
            obs = result.get("observations") or []
            total_findings += len(obs)
            _report_scan(tool_name, result["run"], len(obs))
        except Exception as e:
            _log_step("tool_call", tool=tool_name, status="error", outputSummary=str(e))
            _activity("scan", f"{tool_name} failed: {e}", tool=tool_name, data={"status": "failed", "error": str(e)})

    # 8. Nuclei web DAST
    if "nuclei" in chosen and target_url and project_id:
        _activity("scan", f"Running Nuclei DAST against {target_url}", tool="nuclei")
        try:
            result = harness.run_web_scan(project_id, mode="url", url=target_url, profile="quick")
            obs = result.get("observations") or []
            total_findings += len(obs)
            _report_scan("nuclei", result["run"], len(obs))
        except Exception as e:
            _log_step("tool_call", tool="nuclei", status="error", outputSummary=str(e))
            _activity("scan", f"nuclei failed: {e}", tool="nuclei", data={"status": "failed", "error": str(e)})

    summary = (
        f"Investigation ended. {len(chosen)} tool(s) selected. "
        f"{outcomes['ok']} successful, {outcomes['error']} failed or incomplete, "
        f"{outcomes['skipped']} skipped outcome(s). {total_findings} finding(s) reported."
    )
    if unavailable:
        summary += f" {len(unavailable)} tool group(s) unavailable in this mode."
    if missing_events:
        summary += f" {missing_events} trace event(s) could not be saved."
    if run_id:
        _log_step("observation", outputSummary=summary)
    elif run:
        agent_memory.finish_run(project_id, run["_id"], "completed", summary=summary)
    _activity("info", summary, data={"scope": scope, "tools": chosen, "unavailable": unavailable, "findings": total_findings, "outcomes": outcomes})
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    command = parser.add_mutually_exclusive_group()
    command.add_argument("--verify-browser", action="store_true", help="Run predefined sample-app UI checks")
    command.add_argument("--inspect-api-changes", action="store_true", help="Report endpoints affected by the latest graph update")
    command.add_argument("--find-issues", action="store_true", help="Run CyberSec Agent LLM to find vulnerabilities for a scope")
    parser.add_argument("--project", help="Registered project name or ID")
    parser.add_argument("--service-port", type=int, help="Local harness port")
    parser.add_argument("--scope", help="Security scope description for --find-issues")
    parser.add_argument("--target-url", help="Optional local target URL for --find-issues")
    parser.add_argument("--run-id", help="Run already saved by the dashboard backend")
    parser.add_argument("--session-id", help="Session ID already saved by the dashboard backend")
    args = parser.parse_args(argv)
    if not (args.verify_browser or args.inspect_api_changes or args.find_issues):
        if args.project is not None or args.service_port is not None:
            parser.error("choose --verify-browser, --inspect-api-changes, or --find-issues")
        parser.print_help()
        return 0
    if not args.project and not (args.find_issues and args.target_url):
        parser.error("--project is required (or pass --target-url with --find-issues)")
    if args.service_port is not None:
        if not 1 <= args.service_port <= 65535:
            parser.error("service port must be between 1 and 65535")
        harness.HARNESS_HTTP = f"http://127.0.0.1:{args.service_port}"
    if args.find_issues:
        if not args.scope or not args.scope.strip():
            parser.error("--scope is required with --find-issues")
        project_id = harness.project_id(args.project) if args.project else None
        return find_issues(project_id, args.scope.strip(), args.target_url, args.run_id, args.session_id)
    if args.verify_browser:
        import browser_verify

        return browser_verify.main(args.project)

    import api_changes

    try:
        project_id = harness.project_id(args.project)
        print(json.dumps(api_changes.inspect(project_id), indent=2))
    except (requests.RequestException, RuntimeError, ValueError) as error:
        parser.exit(1, f"Could not inspect API changes: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
