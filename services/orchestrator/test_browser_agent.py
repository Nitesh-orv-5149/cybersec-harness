import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import Mock, patch

import requests

import browser_agent as agent


def page(revision, text, elements=()):
    return {"page": "/", "title": "Test app", "revision": revision,
            "text": text, "elements": list(elements)}


class BrowserTaskTest(unittest.TestCase):
    @patch("browser_agent.harness.log_event")
    @patch("browser_agent.requests.post")
    def test_recovers_with_observe_and_never_repeats_unknown_submission(self, request, log):
        start = page(1, "Order", [{"id": "e1", "name": "Place order"}])
        current = page(2, "Order placed")
        prompts = []

        def fake_post(url, *, json, timeout):
            if url == agent.llm.OLLAMA_URL:
                prompt = self.load_prompt(json)
                variants = {variant["properties"]["action"]["const"]: variant for variant in json["format"]["anyOf"]}
                if prompt["observation"]["elements"]:
                    self.assertEqual(variants["browser_click"]["properties"]["element"]["enum"], ["e1"])
                    self.assertIn("value", variants["browser_fill"]["required"])
                else:
                    self.assertNotIn("browser_click", variants)
                prompts.append(prompt)
                choice = [
                    {"action": "browser_click", "element": "e1"},
                    {"action": "browser_click", "element": "e1"},
                    {"action": "browser_observe"},
                    {"action": "done", "evidence": "Order placed"},
                ][len(prompts) - 1]
                return Mock(**{"json.return_value": {"message": {"content": self.encode(choice)}}})
            if url.endswith("/start"):
                payload = {"sessionId": "s", "observation": start}
            elif url.endswith("/close"):
                payload = {}
            elif json["action"] == "browser_click":
                self.assertEqual(json, {"action": "browser_click", "element": "e1", "revision": 1})
                raise requests.Timeout()
            else:
                self.assertEqual(json, {"action": "browser_observe"})
                payload = {"observation": current}
            return Mock(**{"json.return_value": payload})

        request.side_effect = fake_post
        with redirect_stdout(StringIO()):
            self.assertTrue(agent.run("project", "Place order"))
        self.assertEqual(prompts[1]["history"][-1]["status"], "error")
        self.assertEqual(prompts[2]["history"][-1]["status"], "rejected")
        self.assertEqual(prompts[3]["observation"], current)
        self.assertTrue(request.call_args.args[0].endswith("/s/close"))
        final = log.call_args.kwargs["data"]
        self.assertEqual(final["status"], "completed")
        timing = final["timings"]
        self.assertTrue({"start_ms", "close_ms", "total_ms"} <= timing.keys())
        self.assertEqual([step["status"] for step in timing["steps"]], ["error", "rejected", "ok", "completed"])
        self.assertGreaterEqual(timing["steps"][0]["action_ms"], 0)
        self.assertGreaterEqual(timing["steps"][1]["model_ms"], 0)

    @patch("browser_agent.harness.log_event")
    @patch("browser_agent.decide", return_value={"action": "done", "evidence": "Order placed"})
    @patch("browser_agent.post")
    def test_blocks_unverified_completion(self, post, decide, log):
        post.side_effect = [{"sessionId": "s", "observation": page(1, "Order")}, {}]
        with redirect_stdout(StringIO()):
            self.assertFalse(agent.run("project", "Place order"))
        self.assertEqual(decide.call_count, 3)
        self.assertEqual(post.call_args.args, ("project", "s/close", {}))
        self.assertEqual(log.call_args.kwargs["data"]["status"], "blocked")

    @patch("browser_agent.harness.log_event")
    @patch("browser_agent.decide")
    @patch("browser_agent.post")
    def test_blocks_duplicate_native_submit_when_page_text_changes(self, post, decide, log):
        controls = [{"id": "e1", "name": "Place order", "submits": True}]
        post.side_effect = [
            {"sessionId": "s", "observation": page(1, "Orders", controls)},
            {"observation": page(2, "Orders Order placed", controls)},
            {},
        ]
        click = {"action": "browser_click", "element": "e1"}
        decide.side_effect = [click, click, {"action": "done", "evidence": "Order placed"}]
        with redirect_stdout(StringIO()):
            self.assertTrue(agent.run("project", "Place order"))
        self.assertEqual(decide.call_args_list[1].args[-1], ["e1"])
        self.assertEqual([call.args[1] for call in post.call_args_list], ["start", "s/action", "s/close"])

    @patch("browser_agent.harness.log_event")
    @patch("browser_agent.post")
    def test_reports_run_approval_requirement(self, post, log):
        denied = Mock(status_code=409, **{"json.return_value": {
            "error": "run commands have not been approved in the dashboard (or changed since approval)",
        }})
        post.side_effect = requests.HTTPError(response=denied)
        output = StringIO()
        with redirect_stdout(output):
            self.assertFalse(agent.run("project", "View Orders"))
        self.assertIn("Compare tab", output.getvalue())

    @patch("browser_agent.harness.log_event")
    @patch("browser_agent.decide")
    @patch("browser_agent.post")
    def test_recovers_stale_reference_and_requires_requested_screenshot(self, post, decide, log):
        start = page(1, "Home", [{"id": "e1", "name": "Orders"}])
        refreshed = page(2, "Home", [{"id": "e2", "name": "Orders"}])
        current = page(3, "Order list")
        artifact = "browser-agent/s/orders.png"
        stale = requests.Response()
        stale.status_code = 410
        post.side_effect = [
            {"sessionId": "s", "observation": start},
            requests.HTTPError(response=stale),
            {"observation": refreshed},
            {"observation": current},
            {"observation": current, "result": {"screenshot": artifact}},
            {},
        ]
        done = {"action": "done", "evidence": "Order list"}
        decide.side_effect = [
            {"action": "browser_click", "element": "e1"},
            {"action": "browser_click", "element": "e2"},
            done,
        ]
        output = StringIO()
        with redirect_stdout(output):
            self.assertTrue(agent.run("project", "Open Orders and take a screenshot"))
        self.assertEqual(post.call_args_list[2].args[2], {"action": "browser_observe"})
        self.assertEqual(post.call_args_list[3].args[2]["revision"], 2)
        self.assertEqual(post.call_args_list[4].args[2], {"action": "browser_screenshot"})
        self.assertIn(artifact, output.getvalue())
        self.assertEqual(log.call_args.kwargs["data"]["status"], "completed")

    @patch("browser_agent.harness.log_event")
    @patch("browser_agent.decide", return_value={"action": "blocked"})
    @patch("browser_agent.post")
    def test_captures_partial_screenshot_on_blocked_task(self, post, decide, log):
        artifact = "browser-agent/s/partial.png"
        post.side_effect = [
            {"sessionId": "s", "observation": page(1, "Orders")},
            {"result": {"screenshot": artifact}},
            {},
        ]
        output = StringIO()
        with redirect_stdout(output):
            self.assertFalse(agent.run("project", "Place order and take a screenshot"))
        self.assertIn(f"Partial screenshot artifact {artifact}", output.getvalue())
        self.assertEqual(log.call_args.kwargs["data"]["status"], "blocked")
        self.assertIn("fallback_screenshot_ms", log.call_args.kwargs["data"]["timings"])

    @staticmethod
    def load_prompt(body):
        return json.loads(body["messages"][-1]["content"])

    @staticmethod
    def encode(choice):
        return json.dumps(choice)


if __name__ == "__main__":
    unittest.main()
