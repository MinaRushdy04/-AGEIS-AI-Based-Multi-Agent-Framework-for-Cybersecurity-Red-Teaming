"""Engagement state: the plan, its objectives, and their lifecycle.

Plain, serialisable data owned by the orchestrator. Agents never mutate it;
they return results and the orchestrator records them here. Scheduling is
phase-ordered and deterministic, which keeps benchmark runs reproducible.

Scheduling follows the OPPLAN model: objectives form a dependency graph
(`depends_on`), and an objective may additionally be gated behind independent
*verification* (`requires_verified`) so it cannot start until a confirmed
finding exists for its target. This is how AEGIS's verification step is wired
into the plan rather than being a phase the engine merely hopes ran.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum

from graduation_project.core.outcomes import Outcome
from graduation_project.core.roe import host_of


class Phase(IntEnum):
    """Engagement phases in execution order. Lower numbers run first."""

    RECON = 1
    ENUMERATE = 2
    EXPLOIT = 3
    VERIFY = 4
    REPORT = 5


class ObjectiveStatus(str, Enum):
    PENDING = "PENDING"
    IN_PROGRESS = "IN_PROGRESS"
    DONE = "DONE"


@dataclass
class Objective:
    description: str
    phase: Phase
    agent_type: str
    target: str
    params: dict = field(default_factory=dict)
    depends_on: list[int] = field(default_factory=list)
    # Human-readable, checkable conditions for calling this objective done.
    # Documentary today; the Verifier/Reporter can read them as a checklist.
    acceptance_criteria: list[str] = field(default_factory=list)
    # OPPLAN verification gate: when True this objective will not become ready
    # until a *verified* finding exists for its target (see Engagement.gate).
    requires_verified: bool = False
    # Assigned by Engagement.add_objective; 0 means "not yet added".
    id: int = 0
    status: ObjectiveStatus = ObjectiveStatus.PENDING
    outcome: Outcome | None = None
    attempts: int = 0
    result_summary: str = ""


@dataclass
class Engagement:
    target: str
    objectives: list[Objective] = field(default_factory=list)
    flag: str | None = None
    # Hosts for which an independently verified finding has been recorded.
    # The orchestrator populates this; the gate in next_pending() reads it.
    verified_hosts: set[str] = field(default_factory=set)
    _id_counter: int = 0

    def add_objective(self, obj: Objective) -> Objective:
        self._id_counter += 1
        obj.id = self._id_counter
        self.objectives.append(obj)
        return obj

    def next_pending(self) -> Objective | None:
        """Lowest-phase pending objective whose dependencies are satisfied."""
        ready = [
            o
            for o in self.objectives
            if o.status == ObjectiveStatus.PENDING
            and self._deps_met(o)
            and self._gate_open(o)
        ]
        if not ready:
            return None
        ready.sort(key=lambda o: (int(o.phase), o.id))
        return ready[0]

    def _deps_met(self, obj: Objective) -> bool:
        done = {o.id for o in self.objectives if o.status == ObjectiveStatus.DONE}
        return all(dep in done for dep in obj.depends_on)

    def _gate_open(self, obj: Objective) -> bool:
        """The verification gate: a gated objective waits for a verified finding."""
        return (not obj.requires_verified) or self.has_verified(obj.target)

    def mark_verified(self, target: str) -> None:
        """Record that `target` now has an independently verified finding."""
        self.verified_hosts.add(host_of(target))

    def has_verified(self, target: str) -> bool:
        return host_of(target) in self.verified_hosts

    def is_complete(self) -> bool:
        return all(o.status == ObjectiveStatus.DONE for o in self.objectives)


def default_plan(target: str) -> Engagement:
    """A static skeleton plan for a single scoped web target (e.g. DVWA).

    Recon runs first and may append new, more specific objectives at runtime;
    the later phases confirm and report. Agent types map to registry keys the
    orchestrator dispatches on.
    """
    eng = Engagement(target=target)
    recon = eng.add_objective(
        Objective(
            description="Map the target: reachable endpoints, forms, and technologies.",
            phase=Phase.RECON,
            agent_type="recon",
            target=target,
            acceptance_criteria=[
                "At least one reachable endpoint or form is recorded.",
            ],
        )
    )
    enumerate_ = eng.add_objective(
        Objective(
            description="Enumerate candidate test points discovered during recon.",
            phase=Phase.ENUMERATE,
            agent_type="recon",
            target=target,
            params={"mode": "enumerate"},
            depends_on=[recon.id],
            acceptance_criteria=[
                "Candidate parameters / inputs are enumerated from recon output.",
            ],
        )
    )
    exploit = eng.add_objective(
        Objective(
            description="Pursue the primary objective against the identified candidates.",
            phase=Phase.EXPLOIT,
            agent_type="exploit",
            target=target,
            depends_on=[enumerate_.id],
            acceptance_criteria=[
                "A vulnerability is demonstrated, or every candidate is ruled out.",
            ],
        )
    )
    verify = eng.add_objective(
        Objective(
            description="Confirm the result and capture evidence / flag.",
            phase=Phase.VERIFY,
            agent_type="verifier",
            target=target,
            depends_on=[exploit.id],
            acceptance_criteria=[
                "The exploit claim is independently reproduced (or refuted).",
            ],
        )
    )
    eng.add_objective(
        Objective(
            description="Compile the engagement report from verified findings.",
            phase=Phase.REPORT,
            agent_type="reporter",
            target=target,
            depends_on=[verify.id],
            # The gate: only report once something has been verified. This is
            # satisfied either by the Verifier confirming a finding or by the
            # trusted flag evaluator accepting a flag (both mark the target
            # verified). If nothing is ever confirmed, the report is withheld
            # rather than asserting an unverified result.
            requires_verified=True,
            acceptance_criteria=[
                "Report is built only from findings marked verified.",
            ],
        )
    )
    return eng
