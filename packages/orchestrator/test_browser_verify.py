from contextlib import redirect_stdout
from io import StringIO
import unittest
from unittest.mock import patch

import browser_verify as verify


SCREENSHOT = "browser-agent/test/page.png"
PRIVATE = "never-store-this-value"


class BrowserVerificationTest(unittest.TestCase):
    def check_run(self, approve, *, fail_home=False, fail_order=False):
        page = "/"
        revision = 1
        actions = []
        clicked = False
        network = [
            {"method": "GET", "path": "/", "type": "document", "status": 404 if fail_home else 200},
            {"method": "GET", "path": f"/{PRIVATE}", "type": "fetch", "status": 200, "body": PRIVATE},
        ]
        elements = [
            {"id": "e1", "name": "Item", "role": "textbox", "filled": False},
            {"id": "e2", "name": "Amount (paise)", "role": "textbox", "filled": False},
            {"id": "e3", "name": "Place order", "role": "button", "submits": True},
        ]

        def browser_post(project_id, route, command):
            nonlocal page, revision, clicked
            action = command.get("action", route)
            actions.append(action)
            result = {}
            if route == "s/close":
                return {}
            if action == "browser_click":
                self.assertEqual(command, {"action": action, "element": "e3", "revision": revision})
                clicked = True
                network.append({"method": "POST", "path": "/api/orders", "type": "fetch",
                                "status": 200 if fail_order else 400})
            elif action == "browser_navigate":
                page = command["path"]
            elif action == "browser_network":
                result["network"] = list(network)
            elif action == "browser_console":
                result["console"] = [{"level": "error", "text": PRIVATE, "path": f"/{PRIVATE}"}]
            elif action == "browser_screenshot":
                result["screenshot"] = SCREENSHOT
            revision += 1
            observation = {"page": page, "revision": revision,
                           "title": "Orders demo" if page == "/" else "Orders",
                           "text": f"Track every order {PRIVATE}" if page == "/" else
                           "item is required" if clicked and not fail_order else "",
                           "elements": elements if page == "/orders.html" else []}
            return {"sessionId": "s", "observation": observation, "result": result}

        with patch("browser_verify.browser_agent.post", side_effect=browser_post), \
             patch("browser_verify.agent_memory.start_run", return_value={"_id": "run"}), \
             patch("browser_verify.agent_memory.log_step", return_value={"_id": "step"}) as step, \
             patch("browser_verify.agent_memory.remember", return_value={"_id": "memory"}) as remember, \
             patch("browser_verify.agent_memory.finish_run") as finish, \
             patch("browser_verify.harness.log_event") as activity, redirect_stdout(StringIO()):
            completed = verify.run("project", approve)
        self.assertEqual(actions[-1], "s/close")
        self.assertNotIn(PRIVATE, repr([activity.call_args_list, step.call_args_list, remember.call_args_list]))
        self.assertEqual(remember.call_args.kwargs["evidence"], [{"kind": "event", "id": "step"}])
        return completed, actions, activity.call_args_list, finish.call_args

    def test_denial_skips_every_additional_action(self):
        completed, actions, events, finish = self.check_run(lambda: False)
        self.assertTrue(completed)
        self.assertNotIn("browser_navigate", actions)
        self.assertNotIn("browser_click", actions)
        self.assertEqual(actions.count("browser_screenshot"), 1)
        approval = [e.kwargs["data"] for e in events if e.kwargs["data"]["stage"] == "approval"]
        self.assertEqual(approval[0]["status"], "skipped")
        self.assertEqual(finish.args[2], "completed")

    def test_approval_submits_once_and_failed_requirement_persists(self):
        completed, actions, events, finish = self.check_run(lambda: True, fail_order=True)
        self.assertFalse(completed)
        self.assertEqual(actions.count("browser_click"), 1)
        self.assertEqual(actions.count("browser_screenshot"), 2)
        self.assertEqual(finish.args[2], "failed")
        self.assertIn("error", finish.kwargs)
        result = next(e.kwargs["data"] for e in events if e.kwargs["data"]["requirement"] == verify.EMPTY_ORDER
                      and e.kwargs["data"]["stage"] == "result")
        self.assertEqual(result["screenshot"], SCREENSHOT)
        self.assertFalse(result["checks"]["order_http_400"])

    def test_baseline_failure_does_not_request_approval(self):
        def unexpected_prompt():
            self.fail("Prompted after baseline failure")
        completed, actions, _, finish = self.check_run(unexpected_prompt, fail_home=True)
        self.assertFalse(completed)
        self.assertNotIn("browser_click", actions)
        self.assertEqual(finish.args[2], "failed")

    @patch("browser_verify.sys.stdin.isatty", return_value=False)
    @patch("builtins.input", side_effect=AssertionError("Read a noninteractive approval"))
    def test_noninteractive_confirmation_defaults_to_denial(self, *_):
        self.assertFalse(verify.confirm_optional())


if __name__ == "__main__":
    unittest.main()
