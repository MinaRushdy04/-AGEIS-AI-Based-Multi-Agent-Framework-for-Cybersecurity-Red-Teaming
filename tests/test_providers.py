"""OpenRouter provider + per-provider routing in the shared client.

No network: requests.post is faked. Verifies the OpenRouter request shape, the
object-vs-array response_format choice, fence stripping, error mapping, and that
the client routes by model id and skips a model whose provider has no key.
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

from pydantic import BaseModel

from graduation_project.llm import providers
from graduation_project.llm.client import LLMClient, LLMUnavailable


class Obj(BaseModel):
    value: str


class _Resp:
    def __init__(self, status_code: int, payload: dict | str):
        self.status_code = status_code
        self._payload = payload
        self.text = payload if isinstance(payload, str) else json.dumps(payload)

    def json(self):
        if isinstance(self._payload, str):
            raise ValueError("not json")
        return self._payload


def _ok(content: str, tokens: int = 7) -> _Resp:
    return _Resp(200, {"choices": [{"message": {"content": content}}],
                       "usage": {"total_tokens": tokens}})


def _ok_anthropic(content: str, in_tok: int = 3, out_tok: int = 4) -> _Resp:
    return _Resp(200, {"content": [{"type": "text", "text": content}],
                       "usage": {"input_tokens": in_tok, "output_tokens": out_tok}})


class RouteTests(unittest.TestCase):
    def test_route(self):
        self.assertEqual(providers.route("openai/gpt-4o-mini"), providers.OPENROUTER)
        self.assertEqual(providers.route("meta-llama/llama-3.1-70b"), providers.OPENROUTER)
        self.assertEqual(providers.route("gemini-3.6-flash"), providers.GEMINI)
        self.assertEqual(providers.route("claude-sonnet-4-5"), providers.ANTHROPIC)
        self.assertEqual(providers.route("claude-3-5-haiku-latest"), providers.ANTHROPIC)

    def test_strip_fences(self):
        self.assertEqual(providers._strip_fences('```json\n{"a":1}\n```'), '{"a":1}')
        self.assertEqual(providers._strip_fences('{"a":1}'), '{"a":1}')


class OpenRouterRequestTests(unittest.TestCase):
    def test_object_schema_uses_json_object_mode(self):
        with mock.patch("graduation_project.llm.providers.requests.post",
                        return_value=_ok('{"value":"x"}')) as post:
            gen = providers._generate_openrouter(
                "k", "https://openrouter.ai/api/v1", "openai/gpt-4o-mini", "hi", Obj)
        self.assertEqual(gen.text, '{"value":"x"}')
        self.assertEqual(gen.tokens, 7)
        body = post.call_args.kwargs["json"]
        self.assertEqual(body["response_format"], {"type": "json_object"})
        self.assertEqual(post.call_args.kwargs["headers"]["Authorization"], "Bearer k")
        self.assertTrue(post.call_args.args[0].endswith("/chat/completions"))

    def test_array_schema_omits_response_format(self):
        with mock.patch("graduation_project.llm.providers.requests.post",
                        return_value=_ok('["/a","/b"]')) as post:
            providers._generate_openrouter(
                "k", "https://openrouter.ai/api/v1", "x/y", "hi", list[str])
        self.assertNotIn("response_format", post.call_args.kwargs["json"])

    def test_http_error_maps_to_provider_error(self):
        with mock.patch("graduation_project.llm.providers.requests.post",
                        return_value=_Resp(429, "slow down")):
            with self.assertRaises(providers.ProviderError) as cm:
                providers._generate_openrouter("k", "b", "x/y", "hi", Obj)
        self.assertEqual(cm.exception.code, 429)


class AnthropicRequestTests(unittest.TestCase):
    def test_request_shape_and_token_sum(self):
        with mock.patch("graduation_project.llm.providers.requests.post",
                        return_value=_ok_anthropic('{"value":"x"}')) as post:
            gen = providers._generate_anthropic(
                "k", "https://api.anthropic.com", "2023-06-01",
                "claude-sonnet-4-5", "hi", Obj)
        self.assertEqual(gen.text, '{"value":"x"}')
        self.assertEqual(gen.tokens, 7)  # 3 input + 4 output
        headers = post.call_args.kwargs["headers"]
        self.assertEqual(headers["x-api-key"], "k")
        self.assertEqual(headers["anthropic-version"], "2023-06-01")
        body = post.call_args.kwargs["json"]
        self.assertIn("max_tokens", body)
        self.assertTrue(post.call_args.args[0].endswith("/v1/messages"))

    def test_http_error_maps_to_provider_error(self):
        with mock.patch("graduation_project.llm.providers.requests.post",
                        return_value=_Resp(529, "overloaded")):
            with self.assertRaises(providers.ProviderError) as cm:
                providers._generate_anthropic("k", "b", "v", "claude-x", "hi", Obj)
        self.assertEqual(cm.exception.code, 529)


class ClientRoutingTests(unittest.TestCase):
    def _client(self, **kw) -> LLMClient:
        return LLMClient("", [], max_calls=10, max_tokens=10_000, **kw)

    def test_openrouter_model_runs_with_only_openrouter_key(self):
        client = self._client(openrouter_key="ork", openrouter_base="b")
        self.assertTrue(client.enabled)
        with mock.patch("graduation_project.llm.providers.requests.post",
                        return_value=_ok('{"value":"hi"}')):
            out = client.ask("p", Obj, agent="exploit", purpose="t",
                             models=["openai/gpt-4o-mini"])
        self.assertEqual(out.value, "hi")
        self.assertEqual(client.calls, 1)

    def test_gemini_model_skipped_when_no_gemini_key(self):
        # Only an OpenRouter key: a Gemini model is skipped (no call spent), the
        # OpenRouter fallback answers.
        client = self._client(openrouter_key="ork", openrouter_base="b")
        with mock.patch("graduation_project.llm.providers.requests.post",
                        return_value=_ok('{"value":"ok"}')):
            out = client.ask("p", Obj, agent="exploit", purpose="t",
                             models=["gemini-3.6-flash", "openai/gpt-4o-mini"])
        self.assertEqual(out.value, "ok")
        self.assertEqual(client.calls, 1)  # the skipped Gemini model spent nothing

    def test_claude_model_runs_with_only_anthropic_key(self):
        client = self._client(anthropic_key="ak", anthropic_base="b",
                              anthropic_version="2023-06-01")
        self.assertTrue(client.enabled)
        with mock.patch("graduation_project.llm.providers.requests.post",
                        return_value=_ok_anthropic('{"value":"c"}')):
            out = client.ask("p", Obj, agent="exploit", purpose="t",
                             models=["claude-sonnet-4-5"])
        self.assertEqual(out.value, "c")
        self.assertEqual(client.calls, 1)

    def test_no_keys_means_disabled(self):
        client = self._client()
        self.assertFalse(client.enabled)
        with self.assertRaises(LLMUnavailable):
            client.ask("p", Obj, agent="x", purpose="t", models=["openai/x"])


if __name__ == "__main__":
    unittest.main()
