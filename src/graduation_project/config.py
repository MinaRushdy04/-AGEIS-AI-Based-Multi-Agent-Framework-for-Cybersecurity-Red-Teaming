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

# Dynamic planner: "off" (default — the static default_plan only) or "llm" (the
# Recon agent asks the LLM to turn its findings into a prioritised shortlist of
# focused exploit objectives, appended to the live plan). Planning only — the
# model names what to test; scope, count and target stay enforced in code.
PLANNER = _setting("AEGIS_PLANNER", "off").lower()
# Hard cap, in code, on how many objectives the planner may add per recon pass.
PLANNER_MAX_OBJECTIVES = int(_setting("AEGIS_PLANNER_MAX", "6"))
