"""OPPLAN scheduling + the verification gate.

These tests pin two properties the engagement planner must hold:

1. Scheduling honours the dependency graph (`depends_on`) — an objective is
   not handed out until its prerequisites are DONE.
2. The verification gate (`Objective.requires_verified`) withholds an
   objective until an *independently verified* finding exists for its target.
   A finding becomes verified either because the Verifier reproduced it
   (``Finding.verified=True``) or because the trusted flag evaluator accepted
   a flag for that target.

Together these are how AEGIS's verification step is wired *into* the plan
rather than being a phase the engine merely hopes ran. No network, no Docker.
"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from graduation_project.core.contracts import AgentResult, Finding
from graduation_project.core.engagement import (
    Engagement,
    Objective,
    ObjectiveStatus,
    Phase,
)
from graduation_project.core.orchestrator import Orchestrator
from graduation_project.core.outcomes import Outcome
from graduation_project.core.roe import RulesOfEngagement
from graduation_project.core.store import Store


class _Fixture:
    """A fresh Engagement + Orchestrator + Store wired to one target."""

    def __init__(self, test: unittest.TestCase, target="http://lab", evaluator=None):
        scratch = tempfile.TemporaryDirectory()
        test.addCleanup(scratch.cleanup)
        self.target = target
        self.store = Store(Path(scratch.name) / "engagement.sqlite3")
        self.plan = Engagement(target)
        self.orch = Orchestrator(
            self.plan,
            RulesOfEngagement.for_target(target),
            self.store,
            flag_evaluator=evaluator,
        )

    def register(self, **agents):
        """register(exploit=mock, verifier=mock, ...). Keys are agent_type."""
        for agent_type, agent in agents.items():
            agent.agent_type = agent_type
            self.orch.register_agent(agent)

    def kinds(self):
        return [e["kind"] for e in self.store.events()]


# --------------------------------------------------------------------------
# Unit: Engagement scheduling, no orchestrator.
# --------------------------------------------------------------------------
class SchedulingTests(unittest.TestCase):
    def test_depends_on_blocks_until_parent_done(self):
        eng = Engagement("http://lab")
        a = eng.add_objective(Objective("recon", Phase.RECON, "recon", "http://lab"))
        b = eng.add_objective(
            Objective(
                "exploit", Phase.EXPLOIT, "exploit", "http://lab", depends_on=[a.id]
            )
        )

        # Only the dependency-free objective is ready, even though B is a
        # (numerically) later phase and could otherwise be picked.
        self.assertIs(eng.next_pending(), a)

        a.status = ObjectiveStatus.DONE
        self.assertIs(eng.next_pending(), b)

    def test_requires_verified_blocks_until_target_verified(self):
        eng = Engagement("http://lab")
        gated = eng.add_objective(
            Objective(
                "report",
                Phase.REPORT,
                "reporter",
                "http://lab",
                requires_verified=True,
            )
        )

        # Deps are satisfied (there are none) but the gate is shut.
        self.assertFalse(eng.has_verified("http://lab"))
        self.assertIsNone(eng.next_pending())

        eng.mark_verified("http://lab")
        self.assertTrue(eng.has_verified("http://lab"))
        self.assertIs(eng.next_pending(), gated)

    def test_gate_is_scoped_by_host_not_whole_url(self):
        eng = Engagement("http://lab")
        # Verifying one port of a host opens the gate for another port of the
        # same host (findings are host-scoped, matching the Store/RoE model).
        eng.mark_verified("http://target.local:8080/a")
        self.assertTrue(eng.has_verified("http://target.local:9090/b"))
        self.assertFalse(eng.has_verified("http://other.local"))


# --------------------------------------------------------------------------
# Integration: the gate drives the orchestrator loop.
# --------------------------------------------------------------------------
class VerificationGateTests(unittest.TestCase):
    def _plan(self, fx, *, requires_verified=True):
        exploit = fx.plan.add_objective(
            Objective("exploit", Phase.EXPLOIT, "exploit", fx.target)
        )
        verify = fx.plan.add_objective(
            Objective(
                "verify", Phase.VERIFY, "verifier", fx.target, depends_on=[exploit.id]
            )
        )
        fx.plan.add_objective(
            Objective(
                "report",
                Phase.REPORT,
                "reporter",
                fx.target,
                depends_on=[verify.id],
                requires_verified=requires_verified,
            )
        )

    def test_verifier_confirmation_opens_the_report_gate(self):
        fx = _Fixture(self)
        self._plan(fx)

        exploit = Mock()
        exploit.run.return_value = AgentResult(
            Outcome.SOLVED,
            "found a candidate",
            findings=[Finding(1, "exploit", fx.target, "SQLi?", "maybe")],
        )
        verifier = Mock()
        verifier.run.return_value = AgentResult(
            Outcome.SOLVED,
            "reproduced",
            findings=[
                Finding(2, "verifier", fx.target, "Verified: SQLi", "ok", verified=True)
            ],
        )
        reporter = Mock()
        reporter.run.return_value = AgentResult(Outcome.SOLVED, "wrote report")
        fx.register(exploit=exploit, verifier=verifier, reporter=reporter)

        fx.orch.run()

        # The report only ran because the verifier produced a verified finding.
        reporter.run.assert_called_once()
        self.assertTrue(fx.plan.has_verified(fx.target))
        self.assertTrue(fx.plan.is_complete())

    def test_report_withheld_when_nothing_is_verified(self):
        fx = _Fixture(self)
        self._plan(fx)

        exploit = Mock()
        exploit.run.return_value = AgentResult(Outcome.FAILED, "no luck")
        verifier = Mock()
        # Verifier reviewed but confirmed nothing — no verified finding emitted.
        verifier.run.return_value = AgentResult(Outcome.FAILED, "0 confirmed")
        reporter = Mock()
        reporter.run.return_value = AgentResult(Outcome.SOLVED, "wrote report")
        fx.register(exploit=exploit, verifier=verifier, reporter=reporter)

        fx.orch.run()

        # Gate never opened, so the report is withheld rather than asserting an
        # unverified result. The engagement ends incomplete, by design.
        reporter.run.assert_not_called()
        self.assertFalse(fx.plan.has_verified(fx.target))
        report_obj = fx.plan.objectives[-1]
        self.assertEqual(report_obj.status, ObjectiveStatus.PENDING)
        self.assertFalse(fx.plan.is_complete())

    def test_accepted_flag_opens_gate_even_when_verifier_is_skipped(self):
        fx = _Fixture(self, evaluator=Mock(return_value=True))
        self._plan(fx)

        exploit = Mock()
        exploit.run.return_value = AgentResult(
            Outcome.SOLVED, "captured", flag="FLAG{abc}"
        )
        verifier = Mock()
        verifier.run.return_value = AgentResult(Outcome.SOLVED, "unused")
        reporter = Mock()
        reporter.run.return_value = AgentResult(Outcome.SOLVED, "wrote report")
        fx.register(exploit=exploit, verifier=verifier, reporter=reporter)

        fx.orch.run()

        # Flag acceptance fast-forwards past VERIFY yet still opens the report
        # gate, because the trusted evaluator IS an independent verification.
        verifier.run.assert_not_called()
        reporter.run.assert_called_once()
        self.assertEqual(fx.plan.flag, "FLAG{abc}")
        self.assertTrue(fx.plan.has_verified(fx.target))


# --------------------------------------------------------------------------
# Integration: runtime objective appending (OPPLAN as a live graph).
# --------------------------------------------------------------------------
class RuntimeFollowupsTests(unittest.TestCase):
    def test_recon_can_append_an_exploit_objective_at_runtime(self):
        fx = _Fixture(self)
        fx.plan.add_objective(Objective("recon", Phase.RECON, "recon", fx.target))

        appended = Objective("probe cmdi", Phase.EXPLOIT, "exploit", fx.target)

        class ReconWithFollowups:
            agent_type = "recon"

            def run(self, task):
                return AgentResult(Outcome.FAILED, "mapped the target")

            def followups(self, obj, result):
                return [appended]

        exploit = Mock()
        exploit.run.return_value = AgentResult(Outcome.SOLVED, "exploited")
        fx.orch.register_agent(ReconWithFollowups())
        exploit.agent_type = "exploit"
        fx.orch.register_agent(exploit)

        fx.orch.run()

        # The appended objective was scheduled and dispatched to the exploit agent.
        exploit.run.assert_called_once()
        self.assertIn("objective_appended", fx.kinds())
        self.assertIs(fx.plan.objectives[-1], appended)
        self.assertNotEqual(appended.id, 0)

    def test_non_followup_agents_are_left_untouched(self):
        # A plain agent (no followups method) must not break the loop.
        fx = _Fixture(self)
        fx.plan.add_objective(Objective("recon", Phase.RECON, "recon", fx.target))
        recon = Mock()
        recon.run.return_value = AgentResult(Outcome.FAILED, "done")
        fx.register(recon=recon)

        fx.orch.run()

        recon.run.assert_called_once()
        self.assertNotIn("objective_appended", fx.kinds())


if __name__ == "__main__":
    unittest.main()
