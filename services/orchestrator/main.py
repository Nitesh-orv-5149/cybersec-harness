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

    # Deterministic skip: a tool with an active [clean] memory for this exact endpoint is never
    # re-asked about — this is a code-level gate, not something left to the LLM's judgment (a
    # live test found the LLM does not reliably map a memory's prose back to the right tool).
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

    # Log memory access to the activity feed so the dashboard Agent tab shows it alongside tool calls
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

    # endpoint probes: record every outcome as a memory, clean or finding
    for name in [c for c in chosen if c in ENDPOINT_TOOLS]:
        key = f"{name}|{ep}"
        result = tools.TOOLS[name](endpoint)
        if result is None:
            print(f"[{name}] nothing found")
            agent_memory.remember(project_id, run["_id"], "endpoint", key, "clean", f"ran, nothing found @{endpoint.get('fingerprint', '')}", ttl_hours=24 * 7)
            agent_memory.log_step(project_id, run["_id"], "tool_call", tool=name, status="ok", outputSummary="clean")
            harness.log_event(project_id, "tool_result", f"{name}: nothing found",
                              endpoint=ep, tool=name,
                              data={"status": "clean", "memory": {"verdict": "clean", "ttl": "7d", "key": key}})
            continue
        if "summary" not in result:  # probe couldn't reach the app (e.g. mid-restart): not a verdict, don't store a memory
            print(f"[{name}] error: {result.get('error')}")
            agent_memory.log_step(project_id, run["_id"], "tool_call", tool=name, status="error", outputSummary=str(result.get("error")))
            harness.log_event(project_id, "tool_result", f"{name}: error {result.get('error')}", endpoint=ep, tool=name, data={"status": "error", **result})
            continue
        agent_memory.remember(project_id, run["_id"], "endpoint", key, "finding", result["summary"],
                               confidence="medium", evidence=[{"kind": "event", "id": run["_id"]}])
        agent_memory.log_step(project_id, run["_id"], "tool_call", tool=name, status="ok", outputSummary=result["summary"])
        print(f"[{name}] FINDING: {result['summary']} (severity={result.get('severity')})")
        harness.log_event(project_id, "tool_result", f"{name}: {result['summary']}",
                          endpoint=ep, tool=name, severity=result.get("severity"),
                          data={"status": "finding", "memory": {"verdict": "finding", "confidence": "medium", "key": key}, **result})

    agent_memory.finish_run(project_id, run["_id"], "completed", summary=f"ran {chosen}")

    # dependency scanners: run the chosen real tools in one harness scan (project-wide, not per-endpoint)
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
        except Exception as e:  # harness refused, timed out, or Mongo unavailable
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
            # Open vulnerabilities get re-reported every batch they're still present in — the
            # old dummy store's permanent dedup silently hid a finding after its first sighting,
            # which is the actual bug, not a behavior to preserve. This memory is for
            # traceability, not suppression: there is no "[clean]" counterpart for dependency
            # findings (a clean scan is already reported via the harness.log_event path below).
            key = f"{f['tool']}|{f['evidence'].get('advisoryId')}"
            saved = {**f, "endpoint": f["evidence"].get("advisoryId")}
            scan_run_id = f["evidence"].get("runId")
            # An empty-string id fails the server's evidence validator outright (rejected, not
            # stored) — omit evidence entirely rather than pass one, letting remember() fall back
            # to its own default (the agent run's own id, which always exists).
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


def find_issues(project_id: str | None, scope: str, target_url: str | None = None, run_id: str | None = None) -> int:
    import agent_memory
    import llm
    import tools
    from llm import DEPENDENCY_TOOLS

    status_info = harness.status(project_id) if project_id else {}
    project_name = status_info.get("name") or (target_url or "target-app")
    project_root = status_info.get("root")
    endpoints = harness.all_endpoints(project_id) if project_id else []

    run = {"_id": run_id} if run_id else (
        agent_memory.start_run(project_id, f"Find issues: {scope}") if project_id else None
    )
    outcomes = {"ok": 0, "error": 0, "skipped": 0}
    missing_events = 0

    def _log_step(type_: str, **kw):
        nonlocal missing_events
        if type_ in {"tool_call", "error"}:
            outcomes[kw.get("status", "ok")] += 1
        if "outputSummary" in kw:
            kw["outputSummary"] = kw["outputSummary"][:2000]
        if run and not agent_memory.log_step(project_id, run["_id"], type_, **kw):
            missing_events += 1

    def _report_scan(tool: str, scan_run: dict, count: int):
        status, summary = harness.scan_report(scan_run, count)
        data = {"status": scan_run["status"], "scanRunId": scan_run["_id"], "count": count}
        _log_step("tool_call", tool=tool, status=status, input=data, outputSummary=summary)
        harness.log_event(project_id, "scan", f"{tool}: {summary}", tool=tool, data=data)

    harness.log_event(
        project_id,
        "info",
        f"Starting security investigation for scope: {scope}",
        detail=f"Target URL: {target_url}" if target_url else f"Project: {project_name}",
        data={"scope": scope, "targetUrl": target_url},
    )

    # Discover all ready tools across the full arsenal
    available: list[str] = []
    if project_id:
        available.extend(["ast_reachability", "secret_scan"])
    if target_url:
        available.extend(["auth_probe", "sqli_probe", "security_headers_probe"])

    if project_id:
        try:
            dep_ready = {s["tool"] for s in harness.ready_scanners(project_id)}
            available.extend(sorted(DEPENDENCY_TOOLS & dep_ready))
        except Exception:
            _log_step("error", status="error", outputSummary="Could not read dependency tool readiness")

    scan_kind_map: dict[str, str] = {}  # tool_name -> kind_id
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

    # Deduplicate preserving order
    available = list(dict.fromkeys(available))

    if project_id and run:
        memories = agent_memory.recall(project_id, "project", project_id)
        _log_step("memory_read", outputSummary=f"{len(memories)} memory(ies) recalled")
        harness.log_event(
            project_id,
            "memory",
            f"memory: {len(memories)} prior memory(ies) recalled" if memories else "memory: cold start (no prior memories)",
            tool="memory",
            data={"action": "recall", "count": len(memories)},
        )
    else:
        memories = []

    if not endpoints and target_url:
        endpoints = llm.suggest_endpoints_for_scope(scope, target_url)
        summary = f"The model suggested {len(endpoints)} unverified route(s)."
        _log_step("observation", outputSummary=summary)
        harness.log_event(
            project_id,
            "info",
            summary,
            detail=", ".join(f"{e['method']} {e['path']}" for e in endpoints),
        )

    context = {
        "project_name": project_name,
        "target_url": target_url,
        "endpoints": endpoints,
    }
    chosen, reason = llm.plan_scope_investigation(scope, context, available, memories)
    _log_step("decision", outputSummary=f"chose {chosen} ({reason})")
    harness.log_event(
        project_id,
        "decision",
        f"Agent selected {len(chosen)} tool(s) for scope",
        detail=f"{', '.join(chosen)} ({reason})",
        data={"available": available, "chosen": chosen, "reason": reason},
    )

    total_findings = 0

    # 1. AST reachability
    if "ast_reachability" in chosen and project_id:
        reach = harness.reachability_findings(project_id)
        _log_step("tool_call", tool="ast_reachability", status="ok", outputSummary=f"{len(reach)} reachability finding(s)")
        harness.log_event(
            project_id,
            "tool_result",
            f"ast_reachability: {len(reach)} tainted dataflow finding(s)" if reach else "ast_reachability: no tainted paths found",
            tool="ast_reachability",
            severity="high" if any(f.get("severity") == "high" for f in reach) else ("medium" if reach else "info"),
            data={"status": "finding" if reach else "clean", "count": len(reach)},
        )
        total_findings += len(reach)

    # 2. Source secret scan
    if "secret_scan" in chosen and project_id:
        res = tools.secret_scan({"path": "(source)"}, source_root=project_root)
        if res:
            total_findings += 1
            _log_step("tool_call", tool="secret_scan", status="ok", outputSummary=res["summary"])
            harness.log_event(project_id, "tool_result", f"secret_scan: {res['summary']}", tool="secret_scan", severity=res.get("severity"), data={"status": "finding", **res})
            harness.record_finding(
                project_id,
                res["summary"],
                res.get("severity", "medium"),
                [f"Detected by secret_scan in {project_name}.", f"Locations: {', '.join(res.get('evidence', {}).get('locations', [])[:5])}"],
                suggested_next_step="Move hardcoded secrets to environment variables or a secret manager and rotate exposed credentials.",
                tool="secret_scan",
                evidence=res.get("evidence"),
            )
        else:
            _log_step("tool_call", tool="secret_scan", status="ok", outputSummary="clean")
            harness.log_event(project_id, "tool_result", "secret_scan: no hardcoded secrets found", tool="secret_scan", data={"status": "clean"})

    # 3. HTTP security headers probe
    if "security_headers_probe" in chosen and target_url:
        res = tools.security_headers_probe(target_url=target_url)
        if res and "summary" in res:
            total_findings += 1
            _log_step("tool_call", tool="security_headers_probe", status="ok", outputSummary=res["summary"])
            harness.log_event(project_id, "tool_result", f"security_headers_probe: {res['summary']}", endpoint="/", tool="security_headers_probe", severity=res.get("severity"), data={"status": "finding", **res})
            harness.record_finding(
                project_id,
                res["summary"],
                res.get("severity", "low"),
                res.get("evidence", {}).get("issues") or [res["summary"]],
                suggested_next_step="Add standard HTTP security headers (X-Content-Type-Options, X-Frame-Options / CSP) and disable X-Powered-By.",
                tool="security_headers_probe",
                endpoint="/",
                evidence=res.get("evidence"),
            )
        elif res and "error" in res:
            _log_step("tool_call", tool="security_headers_probe", status="error", outputSummary=res["error"])
            harness.log_event(project_id, "tool_result", f"security_headers_probe: {res['error']}", tool="security_headers_probe", data={"status": "error"})
        else:
            _log_step("tool_call", tool="security_headers_probe", status="ok", outputSummary="clean")
            harness.log_event(project_id, "tool_result", "security_headers_probe: headers look good", tool="security_headers_probe", data={"status": "clean"})

    # 4. Endpoint probes (auth_probe, sqli_probe)
    probe_tools = [t for t in chosen if t in {"auth_probe", "sqli_probe"}]
    if probe_tools and target_url:
        scope_lower = scope.lower()
        matched_eps = [e for e in endpoints if e["path"].lower() in scope_lower]
        target_eps = matched_eps or endpoints[:20] or [{"method": "GET", "path": "/"}]
        for ep in target_eps:
            ep_label = f"{ep['method']} {ep['path']}"
            for name in probe_tools:
                res = tools.TOOLS[name](ep, target_url=target_url)
                if res is None:
                    _log_step("tool_call", tool=name, status="ok", outputSummary=f"No issue reported for {ep_label}")
                    harness.log_event(project_id, "tool_result", f"{name}: clean on {ep_label}", endpoint=ep_label, tool=name, data={"status": "clean"})
                elif "error" in res:
                    _log_step("tool_call", tool=name, status="error", outputSummary=f"{ep_label}: {res['error']}"[:2000])
                    harness.log_event(project_id, "tool_result", f"{name}: error on {ep_label}: {res['error']}", endpoint=ep_label, tool=name, data={"status": "error"})
                else:
                    total_findings += 1
                    _log_step("tool_call", tool=name, status="ok", outputSummary=res["summary"])
                    harness.log_event(project_id, "tool_result", f"{name}: {res['summary']}", endpoint=ep_label, tool=name, severity=res.get("severity"), data={"status": "finding", **res})
                    harness.record_finding(
                        project_id,
                        res["summary"],
                        res.get("severity", "medium"),
                        [f"Found by {name} on {ep_label} ({target_url})."],
                        suggested_next_step="Enforce authentication/authorization and parameter validation on this endpoint.",
                        tool=name,
                        endpoint=ep_label,
                        evidence=res.get("evidence"),
                    )

    # 5. Dependency scanners
    dep_tools = [t for t in chosen if t in DEPENDENCY_TOOLS]
    if dep_tools and project_id:
        harness.log_event(project_id, "scan", f"Running dependency scanners: {', '.join(dep_tools)}", data={"tools": dep_tools})
        try:
            scan_run, dep_findings = tools.run_dependency_scanners(project_id, dep_tools)
            total_findings += len(dep_findings)
            _report_scan(",".join(dep_tools), scan_run, len(dep_findings))
        except Exception as e:
            _log_step("tool_call", tool=",".join(dep_tools), status="error", outputSummary=str(e))
            harness.log_event(project_id, "scan", f"Dependency scan failed: {e}", data={"status": "failed", "error": str(e)})

    # 6. Other scan kinds (gitleaks, checkov, schemathesis)
    for tool_name, kind_id in scan_kind_map.items():
        if tool_name not in chosen or not project_id:
            continue
        harness.log_event(project_id, "scan", f"Running {tool_name} ({kind_id} scan)", tool=tool_name)
        try:
            result = harness.run_scan_kind(project_id, kind_id, confirm_active=(kind_id == "api"))
            obs = result.get("observations") or []
            total_findings += len(obs)
            _report_scan(tool_name, result["run"], len(obs))
        except Exception as e:
            _log_step("tool_call", tool=tool_name, status="error", outputSummary=str(e))
            harness.log_event(project_id, "scan", f"{tool_name} failed: {e}", tool=tool_name, data={"status": "failed", "error": str(e)})

    # 7. Nuclei web DAST
    if "nuclei" in chosen and target_url and project_id:
        harness.log_event(project_id, "scan", f"Running Nuclei DAST against {target_url}", tool="nuclei")
        try:
            result = harness.run_web_scan(project_id, mode="url", url=target_url, profile="quick")
            obs = result.get("observations") or []
            total_findings += len(obs)
            _report_scan("nuclei", result["run"], len(obs))
        except Exception as e:
            _log_step("tool_call", tool="nuclei", status="error", outputSummary=str(e))
            harness.log_event(project_id, "scan", f"nuclei failed: {e}", tool="nuclei", data={"status": "failed", "error": str(e)})

    summary = (
        f"Investigation ended. {len(chosen)} tool(s) selected. "
        f"{outcomes['ok']} successful, {outcomes['error']} failed or incomplete, "
        f"{outcomes['skipped']} skipped outcome(s). {total_findings} finding(s) reported."
    )
    if missing_events:
        summary += f" {missing_events} trace event(s) could not be saved."
    if run_id:
        _log_step("observation", outputSummary=summary)
    elif run:
        agent_memory.finish_run(project_id, run["_id"], "completed", summary=summary)
    harness.log_event(project_id, "info", summary, data={"scope": scope, "tools": chosen, "findings": total_findings})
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
        return find_issues(project_id, args.scope.strip(), args.target_url, args.run_id)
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
