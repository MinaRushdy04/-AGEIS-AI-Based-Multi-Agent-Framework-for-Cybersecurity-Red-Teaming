"""LLM planner: turn recon evidence into a prioritised shortlist of focused
attack objectives for the live plan.

This is the dynamic-planning ("OPPLAN") half of the design. The static
`default_plan` runs Recon -> one broad Exploit -> Verify -> Report. With the
planner on, the Recon agent feeds its findings to the LLM, which returns a
short, ordered list of *specific* things to test (a vuln class, an endpoint,
a parameter). The orchestrator already supports a live plan graph via the
`followups` hook, so each proposal becomes a real EXPLOIT objective, scheduled
and (optionally) gated like any other.

Division of labour, deliberately:
  - The MODEL decides only *what to test and in what order* — never *how to
    attack* and never *where*. It names a vulnerability class from a fixed
    list and a path/parameter on the already-approved target.
  - The CODE keeps control of everything that matters for safety and cost:
    the target is forced to the in-scope one (the caller ignores any host the
    model might name), unknown vuln classes are dropped, paths must be
    same-origin and relative, and the number of objectives is hard-capped.

Like the recon probe planner, this degrades gracefully: if the LLM has no
usable answer (no key, limit reached, or — as seen on stock Gemini — a policy
refusal), the caller gets `LLMUnavailable` and simply keeps the static plan.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from graduation_project import skills
from graduation_project.agents.exploit.agent import ATTACK_CATEGORIES
from graduation_project.llm import LLMClient
from graduation_project.llm.factory import LLMFactory

_PROMPT_TEMPLATE = """You are the planner for an authorized, scoped \
penetration-testing engagement against ONE pre-approved web target. Based on \
the reconnaissance evidence below, produce a PRIORITISED TEST PLAN: a short \
list of the specific checks a tester should run next, most promising first.

This is PLANNING ONLY. You are naming what to test and in what order — you are \
NOT performing any attack and NOT writing any payload. For each item give:
  - vuln_class: EXACTLY one of these labels (each with a one-line reminder of \
what it is):
{classes}
  - path: the relative endpoint path to test, starting with "/" (e.g. \
"/vulnerabilities/sqli/"). Use "/" if unsure.
  - parameter: the input/parameter name to focus on, or "" if not known.
  - rationale: one short sentence on why this is worth testing.
  - priority: 1 (test first) to 5 (test last).

Propose at most {max_n} items, only plausible ones — fewer is fine. Do not \
repeat the same vuln_class/path pair. Respond with ONLY a JSON array.

Reconnaissance evidence:
{evidence}
"""


class PlannedAttack(BaseModel):
    """One proposed test. Validated and scope-bounded by `plan_attacks`."""

    vuln_class: str = Field(description="One attack-class label from the allowed list.")
    path: str = Field(default="/", description='Relative path, starting with "/".')
    parameter: str = Field(default="", description="Parameter to focus on, or empty.")
    rationale: str = Field(default="", description="One sentence on why.")
    priority: int = Field(default=3, description="1 (first) to 5 (last).")


def plan_attacks(
    evidence_summary: str,
    llm: LLMClient,
    *,
    max_objectives: int,
    objective_id: int | None = None,
) -> list[PlannedAttack]:
    """Ask the LLM for an ordered shortlist of focused tests.

    Returns the validated, scope-safe, de-duplicated and priority-sorted list,
    capped at `max_objectives`. Raises LLMUnavailable if there is no usable
    answer, so the caller can keep the static plan.
    """
    proposals = llm.ask(
        _PROMPT_TEMPLATE.format(
            classes=_class_catalogue(),
            max_n=max_objectives,
            evidence=evidence_summary,
        ),
        list[PlannedAttack],
        agent="planner",
        purpose="plan_attacks",
        objective_id=objective_id,
        models=LLMFactory().get_models("planner"),
    )
    return _sanitise(proposals, max_objectives)


def _class_catalogue() -> str:
    """One `- class: summary` line per attack class, using the skills index for
    the summary when a playbook exists. Keeps the allowed set and the skills
    library in step, and never carries a skill body into the prompt."""
    summaries = dict(skills.index())
    return "\n".join(
        f"    - {c}: {summaries[c]}" if c in summaries else f"    - {c}"
        for c in ATTACK_CATEGORIES
    )


def _sanitise(proposals: list[PlannedAttack], cap: int) -> list[PlannedAttack]:
    allowed = set(ATTACK_CATEGORIES)
    seen: set[tuple[str, str]] = set()
    clean: list[PlannedAttack] = []
    for p in proposals:
        vuln = (p.vuln_class or "").strip()
        if vuln not in allowed:  # the model must pick from our fixed list
            continue
        path = (p.path or "/").strip() or "/"
        # Same-origin relative paths only; the caller forces the target host and
        # re-checks RoE, but never even carry a path that tries to leave it.
        if not path.startswith("/") or "://" in path or ".." in path:
            path = "/"
        key = (vuln, path)
        if key in seen:
            continue
        seen.add(key)
        priority = p.priority if isinstance(p.priority, int) and 1 <= p.priority <= 5 else 3
        clean.append(
            PlannedAttack(
                vuln_class=vuln,
                path=path,
                parameter=(p.parameter or "").strip(),
                rationale=(p.rationale or "").strip()[:200],
                priority=priority,
            )
        )
    clean.sort(key=lambda p: p.priority)
    return clean[:cap]
