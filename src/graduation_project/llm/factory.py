"""Role-based model selection for the agents (Decepticon's `LLMFactory` idea).

One shared `LLMClient` still owns the engagement's budget and call log, but each
AGENT ROLE can be given its own ordered list of models. The first model that
returns a usable answer wins; the rest are automatic fallbacks (the client moves
on when a model errors, and — for the exploit loop — when a model declines to
act; see `llm/loop.run_loop_fallback`).

Why this matters for the exploit role: a stock model may perform recon planning
(a reasoning task) but decline to drive an offensive test. Role-based selection
lets the exploit role point at a model that performs authorized security-testing
execution, with fallbacks, WITHOUT touching any other role — and without any
attempt to defeat a model's safety policy. If no configured model will act, the
run simply falls back to the deterministic exploit agent.

Model lists come from `config.models_for_role(role)` (env
`AEGIS_<ROLE>_MODELS`), defaulting to the shared `[GEMINI_MODEL,
GEMINI_FALLBACK_MODEL]`. The factory is the one place that resolves them, so
adding another provider later (a different model id handled by a different
client) is a change here, not in every agent.
"""

from __future__ import annotations

from graduation_project import config


class LLMFactory:
    """Resolves the ordered model list for an agent role."""

    def get_models(self, role: str) -> list[str]:
        """The full ordered list for a role: preferred model first, then
        fallbacks."""
        return config.models_for_role(role)

    def get_model(self, role: str) -> str | None:
        """The preferred (first) model for a role, or None if none configured."""
        models = self.get_models(role)
        return models[0] if models else None

    def get_fallback_models(self, role: str) -> list[str]:
        """The fallback models for a role (everything after the preferred one)."""
        return self.get_models(role)[1:]
