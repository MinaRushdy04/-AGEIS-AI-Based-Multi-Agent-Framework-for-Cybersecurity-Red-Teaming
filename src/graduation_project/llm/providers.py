"""LLM providers behind the shared client.

A provider turns one (model, prompt, schema) into JSON text plus a token count.
Two are supported, chosen per model id by `route`:

  - Gemini (`google-genai`), for plain ids like "gemini-3.6-flash".
  - OpenRouter, an OpenAI-compatible gateway, for "vendor/model" ids like
    "openai/gpt-4o-mini". This is what lets a role use a model from another
    vendor (e.g. one that performs authorized security testing where Gemini
    declines) without changing any agent — only the model list changes.

Both normalise success to `Generation` and failure to `ProviderError`, so the
client's fallback logic treats them the same.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

import requests
from google import genai
from google.genai import errors, types
from pydantic import TypeAdapter

GEMINI = "gemini"
OPENROUTER = "openrouter"
ANTHROPIC = "anthropic"

GEMINI_TIMEOUT_MS = 30_000
GEMINI_ATTEMPTS = 3  # first try + retries on rate limits / server errors
OPENROUTER_TIMEOUT_S = 90
ANTHROPIC_TIMEOUT_S = 90
ANTHROPIC_MAX_TOKENS = 2048


def route(model: str) -> str:
    """Pick the provider for a model id:
      - "claude..." -> Anthropic (Claude Messages API)
      - "vendor/model" (contains "/") -> OpenRouter
      - anything else (e.g. "gemini-3.6-flash") -> Gemini
    """
    if model.startswith("claude"):
        return ANTHROPIC
    return OPENROUTER if "/" in model else GEMINI


@dataclass
class Generation:
    text: str
    tokens: int


class ProviderError(Exception):
    """A provider call failed. `code` is an HTTP-like status (or None for a
    transport error); the client decides from it whether to try another model."""

    def __init__(self, code: int | None, message: str) -> None:
        super().__init__(f"HTTP {code} {message}" if code else message)
        self.code = code
        self.message = message


def generate(
    provider: str, model: str, prompt: str, schema: type, *, keys: dict[str, str]
) -> Generation:
    if provider == OPENROUTER:
        return _generate_openrouter(
            keys["openrouter_key"], keys["openrouter_base"], model, prompt, schema
        )
    if provider == ANTHROPIC:
        return _generate_anthropic(
            keys["anthropic_key"], keys["anthropic_base"],
            keys["anthropic_version"], model, prompt, schema,
        )
    return _generate_gemini(keys["gemini_key"], model, prompt, schema)


def _generate_gemini(api_key: str, model: str, prompt: str, schema: type) -> Generation:
    http_options = types.HttpOptions(
        timeout=GEMINI_TIMEOUT_MS,
        retry_options=types.HttpRetryOptions(attempts=GEMINI_ATTEMPTS),
    )
    try:
        with genai.Client(api_key=api_key, http_options=http_options) as client:
            response = client.models.generate_content(
                model=model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json", response_schema=schema
                ),
            )
    except errors.APIError as exc:
        raise ProviderError(exc.code, exc.message) from exc
    tokens = response.usage_metadata.total_token_count if response.usage_metadata else 0
    return Generation(response.text or "", tokens or 0)


def _generate_openrouter(
    api_key: str, base_url: str, model: str, prompt: str, schema: type
) -> Generation:
    schema_json = json.dumps(TypeAdapter(schema).json_schema())
    is_object = TypeAdapter(schema).json_schema().get("type") == "object"
    body: dict = {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": "You output one JSON value and nothing else: no prose, "
                "no explanation, no markdown code fences.",
            },
            {
                "role": "user",
                "content": f"{prompt}\n\nReturn only JSON that validates against "
                f"this JSON Schema:\n{schema_json}",
            },
        ],
        "temperature": 0,
    }
    # json_object mode forces a JSON *object*, so use it only when the schema's
    # top level is an object (Step); for array schemas (recon paths, planner
    # attacks) rely on the instruction above and lenient parsing.
    if is_object:
        body["response_format"] = {"type": "json_object"}
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    url = f"{base_url.rstrip('/')}/chat/completions"
    try:
        response = requests.post(url, json=body, headers=headers, timeout=OPENROUTER_TIMEOUT_S)
    except requests.RequestException as exc:
        raise ProviderError(None, f"{type(exc).__name__}: {exc}") from exc
    if response.status_code != 200:
        raise ProviderError(response.status_code, response.text[:200])
    try:
        data = response.json()
        choice = data["choices"][0]["message"]["content"] or ""
    except (ValueError, KeyError, IndexError) as exc:
        raise ProviderError(None, f"malformed response: {exc}") from exc
    tokens = (data.get("usage") or {}).get("total_tokens", 0) or 0
    return Generation(_strip_fences(choice), tokens)


def _generate_anthropic(
    api_key: str, base_url: str, version: str, model: str, prompt: str, schema: type
) -> Generation:
    schema_json = json.dumps(TypeAdapter(schema).json_schema())
    body = {
        "model": model,
        "max_tokens": ANTHROPIC_MAX_TOKENS,
        "temperature": 0,
        "system": "You output one JSON value and nothing else: no prose, no "
        "explanation, no markdown code fences.",
        "messages": [
            {
                "role": "user",
                "content": f"{prompt}\n\nReturn only JSON that validates against "
                f"this JSON Schema:\n{schema_json}",
            }
        ],
    }
    headers = {
        "x-api-key": api_key,
        "anthropic-version": version,
        "content-type": "application/json",
    }
    url = f"{base_url.rstrip('/')}/v1/messages"
    try:
        response = requests.post(url, json=body, headers=headers, timeout=ANTHROPIC_TIMEOUT_S)
    except requests.RequestException as exc:
        raise ProviderError(None, f"{type(exc).__name__}: {exc}") from exc
    if response.status_code != 200:
        raise ProviderError(response.status_code, response.text[:200])
    try:
        data = response.json()
        # content is a list of blocks; concatenate the text blocks.
        text = "".join(b.get("text", "") for b in data["content"] if b.get("type") == "text")
    except (ValueError, KeyError, TypeError) as exc:
        raise ProviderError(None, f"malformed response: {exc}") from exc
    usage = data.get("usage") or {}
    tokens = (usage.get("input_tokens", 0) or 0) + (usage.get("output_tokens", 0) or 0)
    return Generation(_strip_fences(text), tokens)


def _strip_fences(text: str) -> str:
    """Drop a ```json ... ``` wrapper if a model adds one despite the instruction."""
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = stripped.split("\n", 1)[-1] if "\n" in stripped else stripped[3:]
        if stripped.endswith("```"):
            stripped = stripped[: -3]
    return stripped.strip()
