"""LLM client and Recon planner tests: the real google-genai SDK talking to a
local fake Gemini, so they need neither an API key nor internet access."""

import json
import os
import re
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from pydantic import BaseModel

from graduation_project.agents.recon import agent as recon_agent
from graduation_project.agents.recon.agent import ReconAgent
from graduation_project.agents.recon.llm_planner import suggest_probes
from graduation_project.core.contracts import Finding, Task
from graduation_project.core.store import Store
from graduation_project.llm import LLMClient, LLMUnavailable
from graduation_project.llm import providers as providers_module


def reply(text, tokens=10):
    return 200, {
        "candidates": [{"content": {"role": "model", "parts": [{"text": text}]}}],
        "usageMetadata": {"totalTokenCount": tokens},
    }


def error(code, message="nope"):
    return code, {"error": {"code": code, "message": message, "status": "ERROR"}}


class FakeGemini(unittest.TestCase):
    """Base class. self.answers maps a model name to its (status, body)."""

    def setUp(self):
        self.answers = {}
        self.requests = []
        test = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                model = re.search(r"models/([^:]+):generateContent", self.path).group(1)
                test.requests.append((model, body))
                status, payload = test.answers[model]
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        for patch in (
            mock.patch.dict(os.environ, {
                "GOOGLE_GEMINI_BASE_URL": f"http://127.0.0.1:{server.server_port}",
                "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1",
            }),
            mock.patch.object(providers_module, "GEMINI_ATTEMPTS", 1),  # no retry delays
        ):
            patch.start()
            self.addCleanup(patch.stop)

        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.store = Store(Path(scratch.name) / "run.sqlite3")

    def client(self, **limits):
        limits = {"max_calls": 10, "max_tokens": 1000, **limits}
        return LLMClient("fake-key", ["main", "backup"], record=self.store.log_event, **limits)

    def ask(self, llm, schema=list[str]):
        return llm.ask("question?", schema, agent="recon", purpose="test", objective_id=7)

    def models_called(self):
        return [model for model, _ in self.requests]


class LLMClientTests(FakeGemini):
    def test_answer_is_validated_and_recorded(self):
        class Plan(BaseModel):
            tool: str
            reason: str

        self.answers["main"] = reply('{"tool": "sqlmap", "reason": "id looks injectable"}', 42)
        llm = self.client()
        self.assertEqual(self.ask(llm, Plan).tool, "sqlmap")
        self.assertEqual((llm.calls, llm.tokens), (1, 42))
        config = self.requests[0][1]["generationConfig"]
        self.assertEqual(config["responseMimeType"], "application/json")

        [event] = [e for e in self.store.events() if e["kind"] == "llm_call"]
        self.assertEqual(
            {k: event[k] for k in ("agent", "purpose", "objective_id", "model", "ok", "tokens")},
            {"agent": "recon", "purpose": "test", "objective_id": 7,
             "model": "main", "ok": True, "tokens": 42},
        )
        self.assertEqual(event["prompt"], "question?")
        self.assertIn("sqlmap", event["reply"])
        self.assertNotIn("fake-key", json.dumps(event))

    def test_falls_back_when_a_model_cannot_answer(self):
        cases = {
            "overloaded": error(503), "rate limited": error(429), "not JSON": reply("sorry"),
            "wrong shape": reply('{"a": 1}'), "empty": (200, {"candidates": []}),
        }
        self.answers["backup"] = reply('["/ok"]')
        for name, answer in cases.items():
            with self.subTest(name):
                self.answers["main"] = answer
                self.assertEqual(self.ask(self.client()), ["/ok"])

    def test_unreachable_api_is_unavailable(self):
        with mock.patch.dict(os.environ, {"GOOGLE_GEMINI_BASE_URL": "http://127.0.0.1:1"}):
            with self.assertRaises(LLMUnavailable):
                self.ask(self.client())

    def test_retired_model_is_not_tried_again(self):
        self.answers = {"main": error(404), "backup": reply("[]")}
        llm = self.client()
        self.ask(llm)
        self.ask(llm)
        self.assertEqual(self.models_called(), ["main", "backup", "backup"])

    def test_bad_key_does_not_try_other_models(self):
        self.answers["main"] = error(400, "API key not valid")
        with self.assertRaisesRegex(LLMUnavailable, "API key not valid"):
            self.ask(self.client())
        self.assertEqual(self.models_called(), ["main"])

    def test_limits_stop_further_calls(self):
        self.answers["main"] = reply("[]", tokens=600)
        for limits, message in (({"max_calls": 2}, "call limit"), ({}, "token limit")):
            with self.subTest(message):
                self.requests.clear()
                llm = self.client(**limits)
                self.ask(llm)
                self.ask(llm)
                with self.assertRaisesRegex(LLMUnavailable, message):
                    self.ask(llm)
                self.assertEqual(len(self.requests), 2)

    def test_missing_key(self):
        llm = LLMClient("", ["main"], max_calls=1, max_tokens=1)
        with self.assertRaisesRegex(LLMUnavailable, "GEMINI_API_KEY"):
            self.ask(llm)
        self.assertEqual(self.requests, [])


class ReconTests(FakeGemini):
    task = Task(1, "recon", "http://dvwa", "")

    def test_unsafe_suggestions_are_dropped(self):
        self.answers["main"] = reply('["http://evil.test/", "/../etc", "admin", "/ok"]')
        probes = suggest_probes("- Open port 80/tcp", self.client(), 1)
        self.assertEqual([p.path for p in probes], ["/ok"])
        self.assertIn("Open port 80/tcp", json.dumps(self.requests[0][1]))

    def test_suggested_path_becomes_a_finding(self):
        self.answers["main"] = reply('["/robots.txt"]')
        findings = [Finding(1, "recon", "http://dvwa", "Open port 80", "http")]
        with mock.patch.object(recon_agent, "fetch_path", return_value=(200, "Disallow: /")):
            step = ReconAgent(self.client())._run_llm_planner(self.task, findings)
        self.assertTrue(step.ran)
        self.assertEqual(findings[-1].data["path"], "/robots.txt")

    def test_llm_failure_is_logged_and_does_not_stop_recon(self):
        self.answers = {"main": error(503, "busy"), "backup": error(503, "busy")}
        findings = [Finding(1, "recon", "http://dvwa", "Open port 80", "http")]
        with self.assertLogs(recon_agent.log, "WARNING") as logs:
            step = ReconAgent(self.client())._run_llm_planner(self.task, findings)
        self.assertFalse(step.ran)
        self.assertIn("backup: HTTP 503 busy", logs.output[0])


if __name__ == "__main__":
    unittest.main()
