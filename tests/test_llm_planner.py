"""LLM planner tests: the real google-genai SDK talking to a local fake Gemini,
so they need neither an API key nor internet access."""

import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from graduation_project.agents.recon import agent as recon_agent
from graduation_project.agents.recon.agent import ReconAgent
from graduation_project.agents.recon.llm_planner import LLMUnavailable, suggest_probes
from graduation_project.core.contracts import Finding, Task

MODEL = "test-model"


def reply(text):
    return {"candidates": [{"content": {"role": "model", "parts": [{"text": text}]}}]}


class FakeGemini:
    def __init__(self, status, payload):
        self.requests = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                fake.requests.append((self.path, json.loads(body)))
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class SuggestProbesTests(unittest.TestCase):
    def ask(self, status, payload):
        fake = FakeGemini(status, payload)
        self.addCleanup(fake.close)
        env = {"GOOGLE_GEMINI_BASE_URL": fake.url, "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
        with mock.patch.dict(os.environ, env):
            try:
                return fake, suggest_probes("- Open port 80/tcp", "fake-key", MODEL)
            except LLMUnavailable as exc:
                return fake, exc

    def test_uses_configured_model_and_returns_paths(self):
        fake, probes = self.ask(200, reply('["/robots.txt", "/admin"]'))
        self.assertEqual([p.path for p in probes], ["/robots.txt", "/admin"])
        path, body = fake.requests[0]
        self.assertIn(f"models/{MODEL}:generateContent", path)
        self.assertIn("Open port 80/tcp", json.dumps(body))
        self.assertEqual(body["generationConfig"]["responseMimeType"], "application/json")

    def test_unsafe_suggestions_are_dropped(self):
        _, probes = self.ask(200, reply('["http://evil.test/", "/../etc", "admin", 5, "/ok"]'))
        self.assertEqual([p.path for p in probes], ["/ok"])

    def test_retired_model_is_reported_by_name(self):
        error = {"error": {"code": 404, "message": "model not found", "status": "NOT_FOUND"}}
        _, exc = self.ask(404, error)
        self.assertIsInstance(exc, LLMUnavailable)
        self.assertIn(MODEL, str(exc))
        self.assertIn("404", str(exc))

    def test_empty_and_non_json_replies_are_unavailable(self):
        for payload in ({"candidates": []}, reply("sorry, no")):
            with self.subTest(payload=payload):
                self.assertIsInstance(self.ask(200, payload)[1], LLMUnavailable)

    def test_missing_key(self):
        with self.assertRaisesRegex(LLMUnavailable, "GEMINI_API_KEY"):
            suggest_probes("evidence", "", MODEL)


class ReconAgentTests(unittest.TestCase):
    def test_llm_failure_is_logged_and_does_not_stop_recon(self):
        task = Task(1, "recon", "http://dvwa", "")
        findings = [Finding(1, "recon", "http://dvwa", "Open port 80", "http")]
        with (
            mock.patch.object(recon_agent, "suggest_probes", side_effect=LLMUnavailable("boom")),
            self.assertLogs(recon_agent.log, "WARNING") as logs,
        ):
            step = ReconAgent()._run_llm_planner(task, findings)
        self.assertFalse(step.ran)
        self.assertEqual(step.note, "boom")
        self.assertIn("boom", logs.output[0])


if __name__ == "__main__":
    unittest.main()
