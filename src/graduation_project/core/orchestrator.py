"""The orchestrator: a deterministic scheduler that drives specialist agents.

Intentionally NOT an LLM. It owns the loop, scope enforcement, budget, and
result handling; all language-model work lives in the specialist agents it
dispatches to. This is what makes runs reproducible, cheap, and gradeable —
the properties an XBOW-style benchmark needs.

Loop, per step:
  1. Pick the next pending objective (phase-ordered, dependencies satisfied).
  2. Build a FRESH task with RoE + only the relevant prior findings.
  3. Enforce scope in code, then dispatch to the objective's agent.
  4. Record the outcome to persistent storage; retry transient failures.
  5. On verified flag capture, fast-forward past remaining attack phases to REPORT.
Stops when the budget is spent or no objective remains.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from graduation_project.core.contracts import Agent, AgentResult, Task
from graduation_project.core.engagement import (
    Engagement,
    Objective,
    ObjectiveStatus,
    Phase,
)
from graduation_project.core.outcomes import RETRYABLE, Outcome
from graduation_project.core.roe import RoEViolation, RulesOfEngagement
from graduation_project.core.store import Store


@dataclass
class Budget:
    """Hard caps so an easy challenge can never loop forever or drain quota."""

    max_steps: int = 50
    max_attempts_per_objective: int = 2


class Orchestrator:
    def __init__(
        self,
        engagement: Engagement,
        roe: RulesOfEngagement,
        store: Store,
        budget: Budget | None = None,
        *,
        flag_evaluator: Callable[[str], bool] | None = None,
    ):
        self.engagement = engagement
        self.roe = roe
        self.store = store
        self.budget = budget or Budget()
        self._flag_evaluator = flag_evaluator
        self._agents: dict[str, Agent] = {}
        self._steps = 0

    # -- wiring ---------------------------------------------------------------

    def register_agent(self, agent: Agent) -> None:
        """Deterministic routing: objective.agent_type -> this registry."""
        self._agents[agent.agent_type] = agent

    # -- main loop ------------------------------------------------------------

    def run(self) -> dict:
        self.store.log_event(
            "engagement_start",
            target=self.engagement.target,
            objectives=len(self.engagement.objectives),
            scope=sorted(self.roe.allowed_hosts),
        )
        while not self._should_stop():
            obj = self.engagement.next_pending()
            if obj is None:
                break
            self._steps += 1
            self._execute(obj)
        return self._summary()

    def _should_stop(self) -> bool:
        if self._steps >= self.budget.max_steps:
            self.store.log_event("budget_exhausted", steps=self._steps)
            return True
        return False

    # -- per-objective execution ---------------------------------------------

    def _execute(self, obj: Objective) -> None:
        obj.status = ObjectiveStatus.IN_PROGRESS
        obj.attempts += 1
        task = self._build_task(obj)

        # Code-level scope control: runs BEFORE any agent touches the target.
        try:
            self.roe.enforce(task.target)
        except RoEViolation as exc:
            self.store.log_event(
                "roe_violation", objective_id=obj.id, target=task.target
            )
            self._record(obj, AgentResult(Outcome.BLOCKED, str(exc)))
            return

        agent = self._agents.get(obj.agent_type)
        if agent is None:
            self._record(
                obj,
                AgentResult(
                    Outcome.BLOCKED,
                    f"No agent registered for type {obj.agent_type!r}",
                ),
            )
            return

        self.store.log_event(
            "dispatch",
            objective_id=obj.id,
            agent=obj.agent_type,
            target=task.target,
            phase=obj.phase.name,
            attempt=obj.attempts,
        )
        try:
            result = agent.run(task)
        except Exception as exc:  # isolate agent crashes from the engine
            result = AgentResult(Outcome.ERROR, f"Agent raised: {exc!r}")
        self._record(obj, result)
        self._append_followups(agent, obj, result)

    def _append_followups(
        self, agent: Agent, obj: Objective, result: AgentResult
    ) -> None:
        """Let an agent extend the plan at runtime (OPPLAN is a live graph).

        If an agent implements ``followups(task, result) -> list[Objective]``,
        the returned objectives are added to the engagement and scheduled by
        ``next_pending`` once their dependencies (and any gate) are satisfied.
        Optional and isolated: a missing or misbehaving hook never derails the
        run. Recon uses this to append targeted exploit objectives it discovers.
        """
        hook = getattr(agent, "followups", None)
        if not callable(hook):
            return
        try:
            extra = hook(obj, result)
        except Exception as exc:  # a planning hook must never crash the engine
            self.store.log_event(
                "followups_error", objective_id=obj.id, detail=repr(exc)
            )
            return
        if not isinstance(extra, (list, tuple)):
            return
        for new_obj in extra:
            if not isinstance(new_obj, Objective):
                continue
            added = self.engagement.add_objective(new_obj)
            self.store.log_event(
                "objective_appended",
                objective_id=added.id,
                parent_id=obj.id,
                agent=added.agent_type,
                phase=added.phase.name,
            )

    def _build_task(self, obj: Objective) -> Task:
        # Attach only the findings relevant to this target — selective context.
        context = self.store.findings_for(target=obj.target)
        return Task(
            objective_id=obj.id,
            agent_type=obj.agent_type,
            target=obj.target,
            description=obj.description,
            params=dict(obj.params),
            context=context,
            roe=self.roe,
        )

    def _record(self, obj: Objective, result: AgentResult) -> None:
        self.store.record_result(obj.id, obj.attempts, result)
        obj.outcome = result.outcome
        obj.result_summary = result.summary

        # Open the OPPLAN verification gate for any target an agent has
        # independently confirmed (e.g. the Verifier reproducing a finding).
        for finding in result.findings:
            if finding.verified:
                self.engagement.mark_verified(finding.target)

        # Retry policy: transient outcomes requeue until the budget is spent.
        if (
            result.outcome in RETRYABLE
            and obj.attempts < self.budget.max_attempts_per_objective
        ):
            obj.status = ObjectiveStatus.PENDING
        else:
            obj.status = ObjectiveStatus.DONE

        self._evaluate_flag(obj, result.flag)

    def _evaluate_flag(self, obj: Objective, candidate: str | None) -> None:
        if not candidate or self.engagement.flag is not None:
            return

        if self._flag_evaluator is None:
            status = "unavailable"
        else:
            try:
                status = "accepted" if self._flag_evaluator(candidate) is True else "rejected"
            except Exception:
                # Evaluator errors leave the candidate unverified. Details can contain secrets.
                status = "error"

        self.store.log_event(
            "flag_evaluation", objective_id=obj.id, attempt=obj.attempts, status=status
        )
        if status == "accepted":
            self.engagement.flag = candidate
            # A flag accepted by the trusted evaluator is itself an independent
            # verification of this target, so it opens the gate for the report.
            self.engagement.mark_verified(obj.target)
            self._skip_to_report()

    def _skip_to_report(self) -> None:
        for o in self.engagement.objectives:
            if o.status == ObjectiveStatus.PENDING and o.phase < Phase.REPORT:
                o.status = ObjectiveStatus.DONE
                o.result_summary = "skipped: flag already captured"
                self.store.log_event(
                    "skipped", objective_id=o.id, reason="flag_captured"
                )

    # -- reporting ------------------------------------------------------------

    def _summary(self) -> dict:
        self.store.log_event(
            "engagement_end", flag=bool(self.engagement.flag), steps=self._steps
        )
        return {
            "target": self.engagement.target,
            "flag": self.engagement.flag,
            "steps": self._steps,
            "objectives": [
                {
                    "id": o.id,
                    "phase": o.phase.name,
                    "agent": o.agent_type,
                    "status": o.status.value,
                    "outcome": o.outcome.value if o.outcome else None,
                    "summary": o.result_summary,
                }
                for o in self.engagement.objectives
            ],
        }
