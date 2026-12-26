"""LLM decision layer for Recon: the model looks at what nmap/nikto/headers
already found and suggests a short list of *additional, still passive*
paths worth probing (e.g. /robots.txt, /.git/config, /phpinfo.php).

This is the "AI" half of the hybrid design: the tools stay deterministic
code (reliable, reproducible); the LLM only decides *what to check next*,
never *how to exploit anything*. The model is asked explicitly for
information-gathering suggestions only, and whatever it returns is still
validated and scope-checked by the caller before anything is fetched —
never trusted blindly.

Degrades gracefully: when the shared LLM client has no usable answer, callers
treat that as "no suggestions" and continue with the deterministic findings.
"""

from __future__ import annotations

from dataclasses import dataclass

from graduation_project.llm import LLMClient
from graduation_project.llm.factory import LLMFactory

MAX_SUGGESTIONS = 5

_PROMPT_TEMPLATE = """You are assisting a Recon agent in an authorized, scoped \
penetration-testing engagement against a single pre-approved target.

Your ONLY job: given the reconnaissance evidence below, suggest up to {max_n} \
additional PASSIVE, non-destructive paths worth fetching with a plain HTTP GET \
to gather more information (e.g. common config/info-leak files, backup files, \
admin panels, robots.txt). Do NOT suggest anything that modifies data, submits \
forms, brute-forces credentials, or attempts to exploit a vulnerability — this \
step is reconnaissance only.

Respond with ONLY a JSON array of relative URL paths, each starting with "/". \
Example: ["/robots.txt", "/admin", "/.git/config"]
If nothing useful comes to mind, respond with [].

Reconnaissance evidence so far:
{evidence}
"""


@dataclass
class PlannedProbe:
    path: str


def suggest_probes(
    evidence_summary: str, llm: LLMClient, objective_id: int | None = None
) -> list[PlannedProbe]:
    """Ask the LLM for a short list of additional passive paths to check.

    Raises LLMUnavailable if there is no usable answer, so the caller can skip
    this step cleanly rather than failing the whole Recon objective.
    """
    paths = llm.ask(
        _PROMPT_TEMPLATE.format(max_n=MAX_SUGGESTIONS, evidence=evidence_summary),
        list[str],
        agent="recon",
        purpose="suggest_probes",
        objective_id=objective_id,
        models=LLMFactory().get_models("recon"),
    )
    # Defense in depth: only accept same-origin relative paths. Reject
    # absolute URLs, scheme changes, or traversal; the caller will also
    # re-resolve and RoE-check the final URL, but don't even offer a
    # path that looks like it's trying to leave the target.
    return [
        PlannedProbe(path=p)
        for p in paths[:MAX_SUGGESTIONS]
        if p.startswith("/") and "://" not in p and ".." not in p
    ]
