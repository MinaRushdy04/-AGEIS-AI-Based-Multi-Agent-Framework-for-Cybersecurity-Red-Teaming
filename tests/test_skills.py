"""The attack-skills library (step 6): one playbook per vulnerability class,
loaded on demand, and injected into the LLM exploit agent for a focused
objective.

No network: the LLM agent is driven by a scripted fake that finishes on the
first step and records the prompt it was shown, so we can assert the focused
class's skill reached the model."""

import json
import unittest

from graduation_project import skills
from graduation_project.agents.exploit.agent import ATTACK_CATEGORIES
from graduation_project.agents.exploit.llm_agent import LLMExploitAgent
from graduation_project.core.contracts import Task
from graduation_project.core.outcomes import Outcome
from graduation_project.core.roe import RulesOfEngagement
from graduation_project.llm.loop import Step


class SkillsLibraryTests(unittest.TestCase):
    def test_every_attack_class_has_a_skill(self):
        self.assertEqual(set(skills.available()), set(ATTACK_CATEGORIES))

    def test_each_skill_has_the_header_and_core_sections(self):
        for name in ATTACK_CATEGORIES:
            skill = skills.load_skill(name)
            self.assertIsNotNone(skill, name)
            self.assertTrue(skill.title, name)
            self.assertTrue(skill.summary, f"{name} missing summary")
            self.assertTrue(skill.cwe, f"{name} missing CWE")
            self.assertIn("## How to test", skill.body, name)
            self.assertIn("## How to confirm", skill.body, name)
            self.assertIn("## Remediation", skill.body, name)

    def test_missing_skill_returns_none(self):
        self.assertIsNone(skills.load_skill("does_not_exist"))

    def test_path_escapes_are_refused(self):
        self.assertIsNone(skills.load_skill("../config"))
        self.assertIsNone(skills.load_skill("a/b"))
        self.assertIsNone(skills.load_skill(""))

    def test_index_is_class_and_summary_pairs_without_bodies(self):
        idx = dict(skills.index())
        self.assertEqual(set(idx), set(ATTACK_CATEGORIES))
        for summary in idx.values():
            self.assertNotIn("## ", summary)  # a one-liner, not a body


class _FinishLLM:
    """Scripted fake: records prompts and finishes on the first step."""

    enabled = True

    def __init__(self):
        self.prompts: list[str] = []

    def ask(self, prompt, schema, **labels):
        self.prompts.append(prompt)
        return Step(thought="done", tool="finish",
                    args_json=json.dumps({"summary": "ruled out"}))


class SkillInjectionTests(unittest.TestCase):
    def _run(self, focus):
        llm = _FinishLLM()
        task = Task(objective_id=1, agent_type="exploit", target="http://dvwa",
                    description="d", params={"focus": focus},
                    roe=RulesOfEngagement.for_target("http://dvwa"))
        LLMExploitAgent(llm).run(task)
        return llm.prompts[0]

    def test_focused_objective_injects_only_that_class_skill(self):
        prompt = self._run({"vuln_class": "command_injection", "path": "/vulnerabilities/exec/"})
        self.assertIn("PLAYBOOK for this class", prompt)
        self.assertIn("127.0.0.1", prompt)       # from the command_injection skill
        self.assertNotIn("SLEEP(3)", prompt)     # the sqli_blind skill is NOT loaded

    def test_no_focus_means_no_playbook(self):
        llm = _FinishLLM()
        task = Task(objective_id=1, agent_type="exploit", target="http://dvwa",
                    description="d", roe=RulesOfEngagement.for_target("http://dvwa"))
        LLMExploitAgent(llm).run(task)
        self.assertNotIn("PLAYBOOK for this class", llm.prompts[0])


if __name__ == "__main__":
    unittest.main()
