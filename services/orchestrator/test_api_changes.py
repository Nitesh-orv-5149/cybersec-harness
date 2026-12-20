from contextlib import redirect_stdout
import io
import json
import unittest
from unittest.mock import patch

import api_changes
import main


class ApiChangesTests(unittest.TestCase):
    @patch("main.harness.project_id")
    def test_no_arguments_show_help_without_connecting(self, project_id):
        with redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(main.main([]), 0)
        self.assertIn("--inspect-api-changes", stdout.getvalue())
        project_id.assert_not_called()

    @patch("main.harness.project_id", return_value="project-1")
    @patch("api_changes.harness.project_graph")
    def test_reports_direct_indirect_and_removed_routes(self, graph, project_id):
        graph.return_value = {
            "graphVersion": 3,
            "lastChangedFiles": ["src/orders.js"],
            "lastImpact": {"affectedEndpoints": ["ep:GET /orders"]},
            "lastDiff": {"addedNodes": ["ep:POST /orders"], "removedNodes": ["ep:GET /old", "fn:old"]},
            "graph": {"nodes": [
                {"id": "ep:GET /orders", "kind": "endpoint", "meta": {"method": "GET", "path": "/orders"}},
                {"id": "ep:POST /orders", "kind": "endpoint", "meta": {"method": "POST", "path": "/orders"}},
                {"id": "ep:GET /users", "kind": "endpoint", "meta": {"method": "GET", "path": "/users"}},
            ]},
        }
        with redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(main.main(["--inspect-api-changes", "--project", "sample-app"]), 0)
        project_id.assert_called_once_with("sample-app")
        graph.assert_called_once_with("project-1")
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["graphVersion"], 3)
        self.assertEqual(report["affectedEndpoints"], [
            {"method": "GET", "path": "/orders"}, {"method": "POST", "path": "/orders"},
        ])
        self.assertEqual(report["removedEndpointIds"], ["ep:GET /old"])

    @patch("api_changes.harness.project_graph", return_value={"graph": None})
    def test_project_without_graph_returns_empty_report(self, _graph):
        self.assertEqual(api_changes.inspect("project-1"), {
            "graphVersion": None, "changedFiles": [], "affectedEndpoints": [], "removedEndpointIds": [],
        })
