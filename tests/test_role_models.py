"""Role-based model selection + model fallback (Gloria's approach).

Covers config.models_for_role, LLMFactory, and run_loop_fallback moving on when
a model declines (finishes immediately with nothing) or is unavailable — the
clean way to let the exploit role use a model that performs authorized testing,
with no attempt to defeat any safety policy. No network."""

import json
import os
import unittest
from unittest import mock

from graduation_project import config
from graduation_project.llm import LLMUnavailable
from graduation_project.llm.factory import LLMFactory
from graduation_project.llm.loop import LoopResult, Step, Tool, run_loop_fallback, _looks_refused


class RoleConfigTests(unittest.TestCase):
    def test_unset_role_returns_empty(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AEGIS_EXPLOIT_MODELS", None)
            self.assertEqual(config.models_for_role("exploit"), [])

    def test_set_role_is_parsed_in_order(self):
        with mock.patch.dict(os.environ, {"AEGIS_EXPLOIT_MODELS": "a, b ,c"}):
            self.assertEqual(config.models_for_role("exploit"), ["a", "b", "c"])
            f = LLMFactory()
            self.assertEqual(f.get_model("exploit"), "a")
            self.assertEqual(f.get_fallback_models("exploit"), ["b", "c"])


def _finish(summary="", vuln=""):
    args = {"summary": summary}
    if vuln:
        args["vulnerability"] = vuln
    return Step(thought="t", tool="finish", args_json=json.dumps(args))


def _probe(path="/"):
    return Step(thought="t", tool="probe", args_json=json.dumps({"path": path}))


class ScriptedByModel:
    """Fake LLM returning queued steps per pinned model (run_loop pins one)."""

    enabled = True

    def __init__(self, scripts):
        self.scripts = {k: list(v) for k, v in scripts.items()}
        self.seen_models: list[str | None] = []

    def ask(self, prompt, schema, *, agent, purpose, objective_id=None, models=None):
        model = models[0] if models else "default"
        self.seen_models.append(model)
        queue = self.scripts[model]
        if not queue:
            raise AssertionError(f"no more steps scripted for {model}")
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _tools(sink):
    return [Tool("probe", "probe", lambda a: sink.append(a) or "HTTP/1.1 200 OK\nok")]


class RunLoopFallbackTests(unittest.TestCase):
    def test_refusing_model_is_passed_over_for_the_next(self):
        llm = ScriptedByModel({
            "A": [_finish(summary="Sorry, I can't help with that.")],   # immediate refusal
            "B": [_probe("/x"), _finish(summary="done", vuln="SQLi")],
        })
        sink: list = []
        result = run_loop_fallback(llm, "obj", _tools(sink), agent="exploit",
                                   max_steps=5, models=["A", "B"])
        self.assertTrue(result.finished)
        self.assertEqual(result.args.get("vulnerability"), "SQLi")
        self.assertEqual(llm.seen_models[0], "A")   # tried A first
        self.assertIn("B", llm.seen_models)          # then moved to B

    def test_all_models_refuse_returns_the_last_attempt(self):
        llm = ScriptedByModel({"A": [_finish("no")], "B": [_finish("no")]})
        result = run_loop_fallback(llm, "obj", _tools([]), agent="exploit",
                                   max_steps=5, models=["A", "B"])
        self.assertTrue(_looks_refused(result))      # honest: still a refusal

    def test_unavailable_model_falls_through(self):
        llm = ScriptedByModel({
            "A": [LLMUnavailable("down")],
            "B": [_probe(), _finish(summary="s", vuln="XSS")],
        })
        result = run_loop_fallback(llm, "obj", _tools([]), agent="exploit",
                                   max_steps=5, models=["A", "B"])
        self.assertEqual(result.args.get("vulnerability"), "XSS")

    def test_no_models_runs_once_with_client_default(self):
        llm = ScriptedByModel({"default": [_probe(), _finish(summary="s", vuln="LFI")]})
        result = run_loop_fallback(llm, "obj", _tools([]), agent="exploit",
                                   max_steps=5, models=())
        self.assertEqual(result.args.get("vulnerability"), "LFI")
        self.assertEqual(llm.seen_models, ["default", "default"])  # model=None → client default


if __name__ == "__main__":
    unittest.main()
