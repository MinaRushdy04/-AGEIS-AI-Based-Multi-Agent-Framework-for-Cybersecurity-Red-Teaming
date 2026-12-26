import os
from dotenv import load_dotenv

load_dotenv()


def _setting(name: str, default: str) -> str:
    """An empty value in .env means "use the default"."""
    return os.getenv(name, "").strip() or default


GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = _setting("GEMINI_MODEL", "gemini-3.6-flash")
GEMINI_FALLBACK_MODEL = _setting("GEMINI_FALLBACK_MODEL", "gemini-3.5-flash-lite")

# Limits for one engagement, all agents together.
LLM_MAX_CALLS = int(_setting("LLM_MAX_CALLS", "100"))
LLM_MAX_TOKENS = int(_setting("LLM_MAX_TOKENS", "500000"))

# Which exploit agent to use: "deterministic" (the fixed DVWA checks, default)
# or "llm" (the LLM drives the tools itself; needs GEMINI_API_KEY).
EXPLOIT_AGENT = _setting("AEGIS_EXPLOIT_AGENT", "deterministic").lower()
