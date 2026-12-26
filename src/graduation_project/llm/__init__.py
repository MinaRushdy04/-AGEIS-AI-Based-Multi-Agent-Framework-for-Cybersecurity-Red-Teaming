"""The one LLM client every agent shares."""

from graduation_project.llm.client import LLMClient, LLMUnavailable

__all__ = ["LLMClient", "LLMUnavailable"]
