"""Shared LLM client for the agents.

Create one per engagement, so its limits cover every agent together. It talks to
two providers (Gemini and OpenRouter) through `providers`, choosing one per
model id, so a role can name a model from either vendor. It adds
what a single API call doesn't have:

  - Fallback: if a model is retired, overloaded, rate-limited, or answers with
    something unusable, the next model in the list is tried.
  - Structured replies: the caller passes a type (e.g. `list[str]` or a
    pydantic model) and gets back a validated value of that type, never raw text.
  - Limits: a cap on calls and on tokens, so a run can't drain the API quota.
  - A record: every call is reported to `record` with its prompt, reply, model
    and tokens. main.py stores these in the run's SQLite log.

An agent must keep working without the LLM: catch LLMUnavailable and carry on.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Sequence
from typing import Any, TypeVar

from pydantic import TypeAdapter, ValidationError

from graduation_project import config
from graduation_project.llm import providers
from graduation_project.llm.providers import ProviderError

log = logging.getLogger(__name__)

T = TypeVar("T")

# HTTP statuses where another model may still work. Anything else (bad key,
# bad request) would fail the same way on every model.
_TRY_NEXT_MODEL = {404, 408, 429, 500, 502, 503, 504}


class LLMUnavailable(Exception):
    """No usable answer: no key, limit reached, or every model failed."""


class LLMClient:
    def __init__(
        self,
        api_key: str,
        models: Sequence[str],
        *,
        max_calls: int,
        max_tokens: int,
        record: Callable[..., None] | None = None,
        openrouter_key: str = "",
        openrouter_base: str = "",
        anthropic_key: str = "",
        anthropic_base: str = "",
        anthropic_version: str = "",
    ) -> None:
        self.models = list(dict.fromkeys(m for m in models if m))
        self.max_calls = max_calls
        self.max_tokens = max_tokens
        self.calls = 0
        self.tokens = 0
        self._api_key = api_key
        self._openrouter_key = openrouter_key
        self._openrouter_base = openrouter_base
        self._anthropic_key = anthropic_key
        self._anthropic_base = anthropic_base
        self._anthropic_version = anthropic_version
        self._record = record
        self._retired: set[str] = set()

    @classmethod
    def from_env(cls, record: Callable[..., None] | None = None) -> "LLMClient":
        """Client configured from .env (see env.example). `record` is called as
        record("llm_call", **fields), which matches Store.log_event."""
        return cls(
            config.GEMINI_API_KEY,
            [config.GEMINI_MODEL, config.GEMINI_FALLBACK_MODEL],
            max_calls=config.LLM_MAX_CALLS,
            max_tokens=config.LLM_MAX_TOKENS,
            record=record,
            openrouter_key=config.OPENROUTER_API_KEY,
            openrouter_base=config.OPENROUTER_BASE_URL,
            anthropic_key=config.ANTHROPIC_API_KEY,
            anthropic_base=config.ANTHROPIC_BASE_URL,
            anthropic_version=config.ANTHROPIC_VERSION,
        )

    def _key_for(self, provider: str) -> str:
        if provider == providers.OPENROUTER:
            return self._openrouter_key
        if provider == providers.ANTHROPIC:
            return self._anthropic_key
        return self._api_key

    @property
    def enabled(self) -> bool:
        """True if at least one provider has a key, so an agent should attempt
        the LLM. A model whose provider has no key is skipped at call time."""
        return bool(self._api_key or self._openrouter_key or self._anthropic_key)

    def describe(self) -> str:
        if not self.enabled:
            return "OFF (no GEMINI_API_KEY, OPENROUTER_API_KEY or ANTHROPIC_API_KEY)"
        return " -> ".join(self.models)

    def usage(self) -> str:
        return f"{self.calls}/{self.max_calls} calls, {self.tokens}/{self.max_tokens} tokens"

    def ask(
        self,
        prompt: str,
        schema: type[T],
        *,
        agent: str,
        purpose: str,
        objective_id: int | None = None,
        models: Sequence[str] | None = None,
    ) -> T:
        """Ask one question and return the answer as a validated `schema` value.

        `agent`, `purpose` and `objective_id` only label the call in the record.
        `models` overrides the client's default model list for this call — the
        LLMFactory passes a role's models here, so the exploit role can use
        different models (and fallbacks) from recon. Raises LLMUnavailable if no
        model gives a valid answer.
        """
        if not self.enabled:
            raise LLMUnavailable("no GEMINI_API_KEY configured")

        candidates = list(dict.fromkeys(m for m in (models or self.models) if m))
        failures: list[str] = []
        for model in candidates:
            if model in self._retired:
                failures.append(f"{model}: retired")
                continue
            self._check_limits()
            labels = {"agent": agent, "purpose": purpose, "objective_id": objective_id}
            answer, failure, try_next = self._ask_model(model, prompt, schema, labels)
            if failure is None:
                return answer
            failures.append(f"{model}: {failure}")
            log.warning("LLM call for %s failed on %s: %s", purpose, model, failure)
            if not try_next:
                break
        raise LLMUnavailable("; ".join(failures) or "no Gemini model configured")

    def _check_limits(self) -> None:
        # Checked before a call, so the last one can end slightly over the
        # token limit.
        if self.calls >= self.max_calls:
            raise LLMUnavailable(f"call limit reached ({self.usage()})")
        if self.tokens >= self.max_tokens:
            raise LLMUnavailable(f"token limit reached ({self.usage()})")

    def _ask_model(
        self, model: str, prompt: str, schema: type[T], labels: dict[str, Any]
    ) -> tuple[T | None, str | None, bool]:
        """One model, one question -> (answer, failure reason, try another model?)."""
        provider = providers.route(model)
        key = self._key_for(provider)
        if not key:
            # No key for this model's provider; another model may use one that
            # is set, so keep going down the list without spending a call.
            return None, f"no {provider} key configured", True

        self.calls += 1
        started = time.monotonic()
        answer, failure, try_next = None, None, True
        text, tokens = "", 0
        try:
            generation = providers.generate(
                provider, model, prompt, schema,
                keys={
                    "gemini_key": self._api_key,
                    "openrouter_key": self._openrouter_key,
                    "openrouter_base": self._openrouter_base,
                    "anthropic_key": self._anthropic_key,
                    "anthropic_base": self._anthropic_base,
                    "anthropic_version": self._anthropic_version,
                },
            )
            text, tokens = generation.text, generation.tokens
            answer = TypeAdapter(schema).validate_json(text)
        except ProviderError as exc:
            failure = str(exc)
            try_next = exc.code is None or exc.code in _TRY_NEXT_MODEL
            if exc.code == 404:
                self._retired.add(model)
        except ValidationError as exc:
            failure = f"invalid answer: {exc.errors()[0]['msg']}" if text else "empty answer"
        except Exception as exc:
            # Any remaining transport error; its type depends on the HTTP library.
            failure = f"{type(exc).__name__}: {exc}"

        self.tokens += tokens
        if self._record is not None:
            self._record(
                "llm_call", **labels, model=model, ok=failure is None, error=failure,
                tokens=tokens, seconds=round(time.monotonic() - started, 2),
                prompt=prompt, reply=text,
            )
        return answer, failure, try_next
