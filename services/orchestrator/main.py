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
        if agent_memory.already_clean(project_id, "endpoint", key):
            print(f"[{name}] already clean for {ep} (memory), skipping")
            skipped_clean.append(name)
            harness.log_event(project_id, "tool_result", f"{name}: skipped (memory: already clean)",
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
            agent_memory.remember(project_id, run["_id"], "endpoint", key, "clean", "ran, nothing found", ttl_hours=24 * 7)
            agent_memory.log_step(project_id, run["_id"], "tool_call", tool=name, status="ok", outputSummary="clean")
            harness.log_event(project_id, "tool_result", f"{name}: nothing found",
                              endpoint=ep, tool=name,
                              data={"status": "clean", "memory": {"verdict": "clean", "ttl": "7d", "key": key}})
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
            findings = tools.run_dependency_scanners(project_id, dep_tools)
        except Exception as e:  # harness refused, timed out, or Mongo unavailable
            print(f"[deps] scan failed: {e}")
            harness.log_event(project_id, "scan", f"Dependency scan failed: {e}",
                              tool=",".join(dep_tools), data={"status": "failed", "error": str(e)})
            return
        if not findings:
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    command = parser.add_mutually_exclusive_group()
    command.add_argument("--verify-browser", action="store_true", help="Run predefined sample-app UI checks")
    command.add_argument("--inspect-api-changes", action="store_true", help="Report endpoints affected by the latest graph update")
    parser.add_argument("--project", help="Registered project name or ID")
    parser.add_argument("--service-port", type=int, help="Local harness port")
    args = parser.parse_args(argv)
    if not (args.verify_browser or args.inspect_api_changes):
        if args.project is not None or args.service_port is not None:
            parser.error("choose --verify-browser or --inspect-api-changes")
        parser.print_help()
        return 0
    if not args.project:
        parser.error("--project is required")
    if args.service_port is not None:
        if not 1 <= args.service_port <= 65535:
            parser.error("service port must be between 1 and 65535")
        harness.HARNESS_HTTP = f"http://127.0.0.1:{args.service_port}"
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
