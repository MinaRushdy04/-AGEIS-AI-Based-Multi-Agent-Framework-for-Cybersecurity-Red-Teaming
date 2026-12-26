"""The dynamic planner (step 5): the LLM turns recon findings into a
prioritised shortlist of focused exploit objectives, appended to the live plan.

Driven by a fake LLM (no network). Covers three layers:
  - plan_attacks: validation, de-dup, priority ordering, hard cap.
  - ReconAgent.followups: the gate (AEGIS_PLANNER), building Objectives with a
    forced in-scope target and a focus, and graceful fallback.
  - ExploitAgent: a focused objective runs only its one vuln class, no sweep.
"""

import unittest
from unittest import mock

from graduation_project.agents.exploit.agent import ATTACK_CATEGORIES, ExploitAgent
from graduation_project.agents.recon.agent import ReconAgent
from graduation_project.core.contracts import AgentResult, Finding, Task
from graduation_project.core.engagement import Objective, Phase
from graduation_project.core.outcomes import Outcome
from graduation_project.llm import LLMUnavailable
from graduation_project.llm.planner import PlannedAttack, plan_attacks


class FakeLLM:
    """Stands in for LLMClient.ask: returns one queued value, or raises."""

    def __init__(self, value=None, *, enabled=True, unavailable=False):
        self.enabled = enabled
        self._value = value
        self._unavailable = unavailable
        self.calls = 0

    def ask(self, prompt, schema, **labels):
        self.calls += 1
        if self._unavailable:
            raise LLMUnavailable("down")
        return self._value


def _attack(vuln_class, path="/", parameter="", priority=3):
    return PlannedAttack(
        vuln_class=vuln_class, path=path, parameter=parameter, priority=priority
    )


class PlanAttacksTests(unittest.TestCase):
    def test_drops_unknown_classes_and_caps_and_sorts_by_priority(self):
        proposals = [
            _attack("csrf", "/c", priority=5),
            _attack("not_a_real_class", "/x", priority=1),  # dropped
            _attack("injection", "/vulnerabilities/sqli/", priority=1),
            _attack("xss_stored", "/guestbook", priority=2),
        ]
        out = plan_attacks(
            "evidence", FakeLLM(proposals), max_objectives=2
        )
        self.assertEqual([p.vuln_class for p in out], ["injection", "xss_stored"])

    def test_dedupes_same_class_and_path(self):
        proposals = [_attack("csrf", "/c"), _attack("csrf", "/c"), _attack("csrf", "/d")]
        out = plan_attacks("e", FakeLLM(proposals), max_objectives=9)
        self.assertEqual(len(out), 2)

    def test_rejects_paths_that_try_to_leave_the_origin(self):
        proposals = [
            _attack("injection", "http://evil/x"),
            _attack("csrf", "/../../etc"),
            _attack("xss_dom", "/ok"),
        ]
        out = {p.vuln_class: p.path for p in plan_attacks("e", FakeLLM(proposals), max_objectives=9)}
        self.assertEqual(out["injection"], "/")   # absolute URL -> neutralised
        self.assertEqual(out["csrf"], "/")        # traversal -> neutralised
        self.assertEqual(out["xss_dom"], "/ok")

    def test_every_known_class_is_accepted(self):
        proposals = [_attack(c, f"/p{i}") for i, c in enumerate(ATTACK_CATEGORIES)]
        out = plan_attacks("e", FakeLLM(proposals), max_objectives=99)
        self.assertEqual({p.vuln_class for p in out}, set(ATTACK_CATEGORIES))


class ReconFollowupsTests(unittest.TestCase):
    def setUp(self):
        self.recon = ReconAgent(llm=FakeLLM([_attack("injection", "/vulnerabilities/sqli/", "id", 1)]))
        self.obj = Objective(description="recon", phase=Phase.RECON, agent_type="recon",
                             target="http://dvwa", id=1)
        self.result = AgentResult(Outcome.FAILED, "done",
                                  findings=[Finding(1, "recon", "http://dvwa", "t", "d")])

    def _followups(self, planner="llm"):
        with mock.patch("graduation_project.agents.recon.agent.config") as cfg:
            cfg.PLANNER = planner
            cfg.PLANNER_MAX_OBJECTIVES = 6
            return self.recon.followups(self.obj, self.result)

    def test_off_by_default(self):
        self.assertEqual(self._followups(planner="off"), [])

    def test_no_findings_means_no_plan(self):
        self.result.findings = []
        self.assertEqual(self._followups(), [])

    def test_enumerate_pass_does_not_plan_again(self):
        self.obj.params = {"mode": "enumerate"}
        self.assertEqual(self._followups(), [])

    def test_builds_focused_exploit_objective_on_the_forced_target(self):
        objs = self._followups()
        self.assertEqual(len(objs), 1)
        o = objs[0]
        self.assertEqual(o.phase, Phase.EXPLOIT)
        self.assertEqual(o.agent_type, "exploit")
        self.assertEqual(o.target, "http://dvwa")  # forced, not the model's choice
        self.assertEqual(o.params["focus"]["vuln_class"], "injection")
        self.assertEqual(o.params["focus"]["parameter"], "id")

    def test_unavailable_llm_yields_no_objectives(self):
        self.recon = ReconAgent(llm=FakeLLM(unavailable=True))
        self.assertEqual(self._followups(), [])

    def test_disabled_llm_yields_no_objectives(self):
        self.recon = ReconAgent(llm=FakeLLM([], enabled=False))
        self.assertEqual(self._followups(), [])


class ExploitFocusTests(unittest.TestCase):
    def _task(self, focus):
        return Task(objective_id=1, agent_type="exploit", target="http://dvwa",
                    description="d", params={"focus": focus},
                    context=[Finding(1, "recon", "http://dvwa", "t", "d")])

    def test_focus_runs_only_that_category_and_skips_the_sweep(self):
        agent = ExploitAgent()
        called = []
        # Stub every handler so nothing touches the network; record which ran.
        for cat in ATTACK_CATEGORIES:
            setattr(agent, f"_try_{cat}",
                    (lambda c: lambda task, matched: called.append(c)
                     or AgentResult(Outcome.FAILED, "x"))(cat))
        sweep = mock.patch.object(agent, "_is_dvwa", return_value=True)
        with sweep:
            agent.run(self._task({"vuln_class": "csp", "path": "/", "parameter": ""}))
        self.assertEqual(called, ["csp"])  # only the focused class, not all 12

    def test_unknown_focus_class_falls_through_to_normal_routing(self):
        agent = ExploitAgent()
        with mock.patch.object(agent, "_is_dvwa", return_value=False):
            res = agent.run(self._task({"vuln_class": "bogus"}))
        # No category matched the generic finding and it's not DVWA -> NEEDS_INFO,
        # i.e. it went through the normal path, not the focused one.
        self.assertEqual(res.outcome, Outcome.NEEDS_INFO)


if __name__ == "__main__":
    unittest.main()
