"""Role system prompts for the LLM agents.

Each role can have a `prompts/<role>.md` file that frames its context — for the
exploit role, that it is an authorized, isolated-lab engagement and that it
works only through sandboxed tools. The agent prepends this to its objective.
Loading a missing or unreadable prompt returns "" so a role without a file just
uses its built-in framing."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

_PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"


@lru_cache(maxsize=None)
def load_role_prompt(role: str) -> str:
    name = (role or "").strip()
    if not name or "/" in name or "\\" in name or "." in name:
        return ""
    try:
        return (_PROMPTS_DIR / f"{name}.md").read_text(encoding="utf-8").strip()
    except OSError:
        return ""
