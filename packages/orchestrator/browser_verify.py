"""Predefined sample-app requirements verified through its approved managed browser."""
import sys

import requests

import agent_memory
import browser_agent
import harness

TOOL = "browser_verify"
HOME = "home-load"
EMPTY_ORDER = "empty-order-rejected"
PASSIVE = {"GET", "HEAD", "OPTIONS"}
PATHS = {"/", "/orders.html", "/api/orders"}
METHODS = PASSIVE | {"POST", "PUT", "PATCH", "DELETE", "OTHER"}
RESOURCE_TYPES = {"document", "stylesheet", "script", "image", "font", "fetch", "xhr", "other"}
LEVELS = {"error", "warn", "warning", "info", "debug", "log", "pageerror"}
ERRORS = (requests.RequestException, RuntimeError, KeyError, TypeError, ValueError)


def confirm_optional():
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return False
    try:
        answer = input("Allow one empty order submission in the managed sample app? Type yes to approve: ")
    except EOFError:
        return False
    return answer.strip() == "yes"


def collect_evidence(browser):
    network = browser.action("browser_network")["network"]
    console = browser.action("browser_console")["console"]
    screenshot = browser.action("browser_screenshot")["screenshot"]
    if not browser_agent.SCREENSHOT_PATH.fullmatch(screenshot):
        raise RuntimeError("Invalid screenshot reference")
    safe_network = [{
        "method": row["method"] if row["method"] in METHODS else "OTHER",
        "path": row["path"] if row["path"] in PATHS else "[redacted]",
        "type": row["type"] if row["type"] in RESOURCE_TYPES else "other",
        "status": row["status"] if type(row["status"]) is int and 100 <= row["status"] <= 599 else None,
    } for row in network[-40:]]
    safe_console = [{"level": row["level"] if row["level"] in LEVELS else "other"} for row in console[-40:]]
    return {"network": safe_network, "console": safe_console, "screenshot": screenshot}


def verify_home(browser):
    browser.action("browser_wait", ms=300)
    evidence = collect_evidence(browser)
    observation = browser.observation
    checks = {
        "home_visible": observation["page"] == "/" and observation["title"] == "Orders demo"
        and "Track every order" in observation["text"],
        "home_http_success": any(row["method"] == "GET" and row["path"] == "/" and
                                 row["type"] == "document" and row["status"] == 200 for row in evidence["network"]),
        "passive_load_only": all(row["method"] in PASSIVE for row in evidence["network"]),
    }
    return checks, evidence


def verify_empty_order(browser):
    browser.action("browser_navigate", path="/orders.html")
    before = browser.action("browser_network")["network"]
    observation = browser.observation
    elements = observation["elements"]
    fields_empty = all(
        sum(el["role"] == "textbox" and el["name"] == label and el.get("filled") is False for el in elements) == 1
        for label in ("Item", "Amount (paise)")
    )
    buttons = [el for el in elements if el["role"] == "button" and el["name"] == "Place order"
               and el.get("submits") is True]
    ready = (observation["page"] == "/orders.html" and observation["title"] == "Orders"
             and fields_empty and len(buttons) == 1 and "item is required" not in observation["text"].lower()
             and not any(row["method"] == "POST" and row["path"] == "/api/orders" for row in before))
    if ready:
        browser.action("browser_click", element=buttons[0]["id"])
        browser.action("browser_wait", ms=300)
    evidence = collect_evidence(browser)
    posts = [row for row in evidence["network"] if row["method"] == "POST" and row["path"] == "/api/orders"]
    checks = {
        "empty_form_identified": ready,
        "rejection_visible": ready and "item is required" in browser.observation["text"].lower(),
        "order_http_400": ready and len(posts) == 1 and posts[0]["status"] == 400,
    }
    return checks, evidence


def run(project_id, approve=confirm_optional):
    try:
        run_id = agent_memory.start_run(project_id, "Verify predefined sample-app browser requirements")["_id"]
    except ERRORS:
        print("Could not create browser verification run in agent memory")
        return False

    def event(title, status, stage, requirement=None, **data):
        sender, receiver = ("browser_agent", "orchestrator") if stage == "result" else ("orchestrator", "browser_agent")
        harness.log_event(project_id, "change" if stage == "start" else "tool_result", title, tool=TOOL, required=True,
                          data={"runId": run_id, "status": status, "stage": stage, "requirement": requirement,
                                "from": sender, "to": receiver, **data})

    def verify(requirement, label, check):
        event(f"Verify {label}", "run", "handoff", requirement)
        checks, evidence = check(browser)
        passed = all(checks.values())
        summary = ", ".join(f"{name}={'pass' if ok else 'fail'}" for name, ok in checks.items())
        step = agent_memory.log_step(project_id, run_id, "tool_call", status="ok" if passed else "error",
                                     tool=TOOL, input={"requirement": requirement, "checks": checks}, outputSummary=summary)
        if not step:
            raise RuntimeError("Could not persist requirement result")
        memory = agent_memory.remember(project_id, run_id, "project", f"browser-requirement:{requirement}",
                                       "clean" if passed else "finding", summary,
                                       evidence=[{"kind": "event", "id": step["_id"]}])
        if not memory:
            raise RuntimeError("Could not persist requirement memory")
        event(f"{label.capitalize()} check {'passed' if passed else 'failed'}", "ok" if passed else "failed", "result",
              requirement, checks=checks, **evidence)
        print(f"{requirement}: {summary}")
        return passed

    browser = None
    status = "failed"
    summary = "Browser verification could not complete"
    try:
        event("Browser verification started", "run", "start")
        browser = browser_agent.BrowserSession(project_id)
        if not verify(HOME, "the homepage load", verify_home):
            summary = "Baseline browser requirement failed"
        elif not approve():
            event("Additional check declined or unavailable", "skipped", "approval", EMPTY_ORDER)
            if not agent_memory.log_step(project_id, run_id, "decision", status="skipped",
                                         outputSummary="Additional empty-order check not authorized"):
                raise RuntimeError("Could not persist approval decision")
            status, summary = "completed", "Baseline verified. Additional check skipped"
        else:
            event("Additional check approved", "ok", "approval", EMPTY_ORDER)
            if not agent_memory.log_step(project_id, run_id, "decision", outputSummary="Empty-order check authorized"):
                raise RuntimeError("Could not persist approval decision")
            if verify(EMPTY_ORDER, "empty order rejection", verify_empty_order):
                status, summary = "completed", "Baseline and approved empty-order check verified"
            else:
                summary = "Approved empty-order requirement failed"
    except KeyboardInterrupt:
        status, summary = "cancelled", "Browser verification cancelled"
    except ERRORS:
        summary = "Browser verification stopped because the browser or required storage request failed"
    finally:
        if browser is not None:
            try:
                browser.close()
            except ERRORS:
                status, summary = "failed", "Could not confirm browser session closure"
        try:
            event(summary, status, "result")
        except ERRORS:
            status, summary = "failed", "Could not persist browser verification activity"
        try:
            error = {"error": summary} if status == "failed" else {}
            agent_memory.finish_run(project_id, run_id, status, summary=summary, **error)
        except ERRORS:
            status, summary = "failed", "Could not persist browser verification run status"
    print(summary)
    return status == "completed"


def main(project):
    try:
        project_id = harness.project_id(project, expected_name="sample-app")
    except ERRORS as error:
        print(f"Could not select sample-app: {error}")
        return 1
    return 0 if run(project_id) else 1
