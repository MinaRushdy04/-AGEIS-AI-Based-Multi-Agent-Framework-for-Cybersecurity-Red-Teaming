"""Step 7: the Reporter gives every confirmed class a real writeup (from the
skills library), the LLM writes the executive summary, and the Verifier adds a
plain-language note — all without the LLM ever changing a verdict.

No network: a fake LLM stands in, and the Verifier note step is tested directly
on already-confirmed findings (reproduction itself needs a live target)."""

import unittest

from graduation_project.agents.reporter.agent import ReporterAgent, _GENERIC_VULN_INFO
from graduation_project.agents.verifier.agent import VerifierAgent, _VerificationNote
from graduation_project.core.contracts import Finding, Task
from graduation_project.core.outcomes import Outcome
from graduation_project.core.roe import RulesOfEngagement
from graduation_project.llm import LLMUnavailable

TARGET = "http://dvwa"


class FakeLLM:
    def __init__(self, value, *, enabled=True, unavailable=False):
        self.enabled = enabled
        self._value = value
        self._unavailable = unavailable
        self.calls = 0

    def ask(self, prompt, schema, **labels):
        self.calls += 1
        if self._unavailable:
            raise LLMUnavailable("down")
        return self._value


def _confirmed_pair(source, title, *, severity="high"):
    """An exploit finding + the matching CONFIRMED verifier finding."""
    exploit = Finding(1, "exploit", TARGET, title, "exploit detail", severity,
                      data={"source": source, "parameter": "p", "payload": "x",
                            "endpoint": f"{TARGET}/vulnerabilities/{source}/"})
    verifier = Finding(1, "verifier", TARGET, f"Verified: {title}", "reproduced and matched",
                       severity, verified=True,
                       data={"verdict": "CONFIRMED", "source_finding": title,
                             "reason": "reproduced and matched", "reproduced_response": "ok"})
    return exploit, verifier


def _task(*findings, llm_value="summary text"):
    return Task(objective_id=1, agent_type="reporter", target=TARGET, description="d",
                context=list(findings), roe=RulesOfEngagement.for_target(TARGET))


class ReporterSkillWriteupTests(unittest.TestCase):
    def _report(self, source, title, llm=None):
        ex, vf = _confirmed_pair(source, title)
        res = ReporterAgent(llm).run(_task(ex, vf))
        self.assertEqual(res.outcome, Outcome.SOLVED)
        return res.raw["report_markdown"], res.findings[0].data["findings"][0]

    def test_command_injection_gets_a_real_writeup_not_generic(self):
        md, rf = self._report("cmdi", "OS Command Injection confirmed in 'ip' parameter")
        self.assertEqual(rf["title"].split(" in ")[0], "OS Command Injection")
        self.assertIn("CWE-78", rf["cwe"])
        self.assertNotEqual(rf["remediation"], _GENERIC_VULN_INFO["remediation"])
        self.assertNotIn("Confirmed Vulnerability", md)

    def test_each_formerly_generic_source_now_resolves_to_a_skill(self):
        for source, cwe in [("csrf", "CWE-352"), ("weak_session", "CWE-330"),
                            ("csp", "CWE-693"), ("xss_stored", "CWE-79"),
                            ("file_upload", "CWE-434"), ("xss_dom", "CWE-79")]:
            _, rf = self._report(source, f"{source} confirmed")
            self.assertIn(cwe, rf["cwe"], source)
            self.assertNotEqual(rf["title"].split(" in ")[0], "Confirmed Vulnerability", source)

    def test_handwritten_entry_still_used_for_sqli(self):
        _, rf = self._report("sqli", "SQL Injection confirmed in 'id' parameter")
        self.assertEqual(rf["title"].split(" in ")[0], "SQL Injection")
        self.assertIn("parameterized queries", rf["remediation"].lower())

    def test_unknown_source_falls_back_to_generic(self):
        _, rf = self._report("llm_exploit", "Some finding")
        self.assertEqual(rf["title"].split(" in ")[0], _GENERIC_VULN_INFO["name"])


class ReporterSummaryTests(unittest.TestCase):
    def test_llm_writes_the_executive_summary(self):
        ex, vf = _confirmed_pair("sqli", "SQL Injection confirmed")
        md = ReporterAgent(FakeLLM("AI-WRITTEN SUMMARY.")).run(_task(ex, vf)).raw["report_markdown"]
        self.assertIn("AI-WRITTEN SUMMARY.", md)

    def test_falls_back_to_template_when_llm_unavailable(self):
        ex, vf = _confirmed_pair("sqli", "SQL Injection confirmed")
        md = ReporterAgent(FakeLLM(None, unavailable=True)).run(_task(ex, vf)).raw["report_markdown"]
        self.assertIn("independently", md.lower())  # the template wording

    def test_no_llm_uses_template(self):
        ex, vf = _confirmed_pair("sqli", "SQL Injection confirmed")
        md = ReporterAgent().run(_task(ex, vf)).raw["report_markdown"]
        self.assertIn("confirmed", md.lower())


class VerifierNoteTests(unittest.TestCase):
    def test_llm_note_is_attached_without_changing_the_verdict(self):
        f = Finding(1, "verifier", TARGET, "Verified: X", "reproduced", "high",
                    verified=True, data={"verdict": "CONFIRMED", "source_finding": "X"})
        llm = FakeLLM([_VerificationNote(title="X", note="An attacker could run commands.")])
        VerifierAgent(llm)._add_llm_notes([f])
        self.assertEqual(f.data["llm_explanation"], "An attacker could run commands.")
        self.assertEqual(f.data["verdict"], "CONFIRMED")  # unchanged
        self.assertTrue(f.verified)

    def test_note_failure_leaves_findings_untouched(self):
        f = Finding(1, "verifier", TARGET, "Verified: X", "reproduced", "high",
                    verified=True, data={"verdict": "CONFIRMED", "source_finding": "X"})
        VerifierAgent(FakeLLM(None, unavailable=True))._add_llm_notes([f])
        self.assertNotIn("llm_explanation", f.data)

    def test_no_llm_means_no_note(self):
        f = Finding(1, "verifier", TARGET, "Verified: X", "reproduced", "high",
                    verified=True, data={"verdict": "CONFIRMED", "source_finding": "X"})
        VerifierAgent()._add_llm_notes([f])
        self.assertNotIn("llm_explanation", f.data)

    def test_reporter_renders_the_verification_note(self):
        ex = Finding(1, "exploit", TARGET, "X", "d", "high", data={"source": "cmdi"})
        vf = Finding(1, "verifier", TARGET, "Verified: X", "reproduced", "high",
                     verified=True, data={"verdict": "CONFIRMED", "source_finding": "X",
                                          "llm_explanation": "Remote code execution risk."})
        md = ReporterAgent().run(_task(ex, vf)).raw["report_markdown"]
        self.assertIn("Why it matters:", md)
        self.assertIn("Remote code execution risk.", md)


if __name__ == "__main__":
    unittest.main()
