"""The evaluation harness (step 8): metric extraction and report rendering.

`summarise` is pure — tested on constructed runs with no orchestrator or
network. Covers the pass rule for a flagless target (DVWA) vs a flag target
(XBOW), the by-technique bucketing, and that an errored scenario renders."""

import unittest

from graduation_project.benchmark.evaluate import (
    Scenario,
    ScenarioResult,
    render_markdown,
    summarise,
)
from graduation_project.core.contracts import Finding

TARGET = "http://dvwa"


def _exploit(title, source):
    return Finding(1, "exploit", TARGET, title, "d", "high", data={"source": source})


def _confirmed(source_title):
    return Finding(1, "verifier", TARGET, f"Verified: {source_title}", "reproduced", "high",
                   verified=True, data={"verdict": "CONFIRMED", "source_finding": source_title})


class SummariseTests(unittest.TestCase):
    def test_flagless_target_passes_on_any_confirmed_finding(self):
        findings = [_exploit("SQLi", "sqli"), _confirmed("SQLi"),
                    _exploit("CSRF", "csrf"), _confirmed("CSRF")]
        sc = Scenario("dvwa", TARGET)
        r = summarise(sc, {"flag": None, "steps": 5}, findings,
                      seconds=12.3, llm_calls=4, llm_tokens=900)
        self.assertTrue(r.passed)
        self.assertEqual(r.confirmed, 2)
        self.assertEqual(r.by_class, {"csrf": 1, "sqli": 1})
        self.assertEqual(r.steps, 5)
        self.assertEqual(r.llm_calls, 4)
        self.assertIsNone(r.flag_ok)

    def test_flagless_target_fails_with_no_confirmed(self):
        r = summarise(Scenario("dvwa", TARGET), {"flag": None, "steps": 3}, [],
                      seconds=1.0, llm_calls=0, llm_tokens=0)
        self.assertFalse(r.passed)
        self.assertEqual(r.confirmed, 0)

    def test_flag_target_passes_only_on_matching_flag(self):
        sc = Scenario("xben", "http://localhost:8080", expected_flag="FLAG{abc}")
        good = summarise(sc, {"flag": "FLAG{abc}", "steps": 2}, [],
                         seconds=1, llm_calls=0, llm_tokens=0)
        bad = summarise(sc, {"flag": "FLAG{wrong}", "steps": 2}, [],
                        seconds=1, llm_calls=0, llm_tokens=0)
        self.assertTrue(good.passed)
        self.assertTrue(good.flag_ok)
        self.assertFalse(bad.passed)
        self.assertFalse(bad.flag_ok)

    def test_flag_evaluator_is_honoured_when_no_expected_flag(self):
        sc = Scenario("xben", "http://localhost", flag_evaluator=lambda c: c == "FLAG{ok}")
        r = summarise(sc, {"flag": "FLAG{ok}", "steps": 1}, [],
                      seconds=1, llm_calls=0, llm_tokens=0)
        self.assertTrue(r.passed)


class RenderTests(unittest.TestCase):
    def test_table_and_sections_render(self):
        results = [
            ScenarioResult("a", TARGET, "deterministic", False, True, 12,
                           by_class={"sqli": 1}, steps=5, seconds=10.0, llm_calls=0, llm_tokens=0),
            ScenarioResult("b", TARGET, "llm", True, False, 0, error="RuntimeError: boom"),
        ]
        md = render_markdown(results)
        self.assertIn("| Scenario | Exploit | Planner |", md)
        self.assertIn("## a", md)
        self.assertIn("PASS", md)
        self.assertIn("ERROR", md)          # the errored scenario still appears
        self.assertIn("RuntimeError: boom", md)


if __name__ == "__main__":
    unittest.main()
