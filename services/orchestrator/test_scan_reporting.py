import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import requests

import harness
from main import find_issues


class ScanReportingTest(unittest.TestCase):
    def test_run_summary_distinguishes_success_partial_coverage_and_skips(self):
        log_step = Mock(return_value={"_id": "event"})
        memory = SimpleNamespace(recall=Mock(return_value=[]), log_step=log_step)
        llm = SimpleNamespace(
            DEPENDENCY_TOOLS={"npm-audit"},
            plan_scope_investigation=Mock(return_value=(["npm-audit", "checkov", "gitleaks"], "fixture")),
        )
        tools = SimpleNamespace(run_dependency_scanners=Mock(return_value=({"_id": "dep", "status": "completed"}, [])))
        result = Mock(side_effect=[
            {"run": {"_id": "secrets", "status": "unavailable"}, "observations": []},
            {"run": {"_id": "iac", "status": "partial"}, "observations": []},
        ])
        with patch.dict("sys.modules", {"agent_memory": memory, "llm": llm, "tools": tools}), patch.multiple(
            harness,
            status=Mock(return_value={}),
            all_endpoints=Mock(return_value=[]),
            ready_scanners=Mock(return_value=[{"tool": "npm-audit"}]),
            ready_scan_kinds=Mock(return_value=[
                {"id": "secrets", "tools": [{"state": "ready"}]},
                {"id": "iac", "tools": [{"state": "ready"}]},
            ]),
            web_overview=Mock(return_value={}),
            log_event=Mock(),
            run_scan_kind=result,
        ):
            self.assertEqual(find_issues("project", "Review reports", run_id="agent-run"), 0)

        outcomes = {call.kwargs["input"]["scanRunId"]: call.kwargs["status"]
                    for call in log_step.call_args_list if call.args[-1] == "tool_call"}
        self.assertEqual(outcomes, {"dep": "ok", "secrets": "skipped", "iac": "error"})
        self.assertIn("1 successful, 1 failed or incomplete, 1 skipped", log_step.call_args.kwargs["outputSummary"])

    def test_only_completed_scans_report_success(self):
        for state, trace_status in (
            ("completed", "ok"), ("failed", "error"), ("partial", "error"),
            ("incomplete", "error"), ("unavailable", "skipped"), ("cancelled", "skipped"),
        ):
            with self.subTest(state=state):
                status, summary = harness.scan_report({"status": state}, 0)
                self.assertEqual(status, trace_status)
                self.assertIn(state, summary)

    @patch("harness.time.sleep")
    @patch("harness.requests.get")
    def test_http_error_propagates_instead_of_becoming_an_empty_success(self, get, _sleep):
        get.return_value.raise_for_status.side_effect = requests.HTTPError("database unavailable")
        with self.assertRaises(requests.HTTPError):
            harness._poll_scan("http://localhost/results", "example", 5)
        get.return_value.json.assert_not_called()

    @patch("harness.time.sleep")
    @patch("harness.requests.get")
    def test_poll_uses_the_requested_run_and_requires_results_on_success(self, get, _sleep):
        result = {"run": {"_id": "example", "status": "completed"}, "observations": []}
        get.side_effect = [
            Mock(**{"json.return_value": {"run": {"_id": "example", "status": "running"}}}),
            Mock(**{"json.return_value": result}),
            Mock(**{"json.return_value": {**result, "run": {"_id": "other", "status": "completed"}}}),
            Mock(**{"json.return_value": {"run": result["run"]}}),
        ]
        self.assertEqual(harness._poll_scan("http://localhost/results", "example", 5), result)
        with self.assertRaisesRegex(RuntimeError, "invalid scan record"):
            harness._poll_scan("http://localhost/results", "example", 5)
        with self.assertRaisesRegex(RuntimeError, "invalid observations"):
            harness._poll_scan("http://localhost/results", "example", 5)
