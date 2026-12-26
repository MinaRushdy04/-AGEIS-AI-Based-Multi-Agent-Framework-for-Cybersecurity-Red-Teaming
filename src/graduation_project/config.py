import os
from dotenv import load_dotenv

load_dotenv()


def _setting(name: str, default: str) -> str:
    """An empty value in .env means "use the default"."""
    return os.getenv(name, "").strip() or default


GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = _setting("GEMINI_MODEL", "gemini-3.6-flash")
GEMINI_FALLBACK_MODEL = _setting("GEMINI_FALLBACK_MODEL", "gemini-3.5-flash-lite")

# OpenRouter (an OpenAI-compatible gateway) is the second provider. It lets a
# role name a model from any vendor OpenRouter fronts, e.g. a model that
# performs authorized security testing where Gemini declines. A model id that
# contains "/" (OpenRouter's "vendor/model" form, e.g. "openai/gpt-4o-mini") is
# routed here; a plain id (e.g. "gemini-3.6-flash") stays on Gemini. Set the key
# to any non-empty placeholder when the real key is injected by a proxy as an
# Authorization header (same pattern as GEMINI_API_KEY in the cloud lab).
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "").strip()
OPENROUTER_BASE_URL = _setting("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1")

# Anthropic (Claude Messages API) is the third provider, for teams who already
# have Claude API credit. A model id that starts with "claude" (e.g.
# "claude-sonnet-4-5") is routed here. Set the key to any non-empty placeholder
# when a proxy injects it as the x-api-key header (same pattern as the others).
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "").strip()
ANTHROPIC_BASE_URL = _setting("ANTHROPIC_BASE_URL", "https://api.anthropic.com")
ANTHROPIC_VERSION = _setting("ANTHROPIC_VERSION", "2023-06-01")

# Limits for one engagement, all agents together.
LLM_MAX_CALLS = int(_setting("LLM_MAX_CALLS", "100"))
LLM_MAX_TOKENS = int(_setting("LLM_MAX_TOKENS", "500000"))

# Per-role model lists (Decepticon-style role specialisation). Each role can
# name its own ordered list of models; the first that gives a usable answer
# wins, and the rest are fallbacks. A role left unset returns [] — meaning "use
# the shared client's default models" ([GEMINI_MODEL, GEMINI_FALLBACK_MODEL]) —
# so nothing changes until a role is configured. This is what lets the exploit
# role point at a different model from recon (e.g. one that performs authorized
# offensive testing) without touching any other role. Set e.g.:
#   AEGIS_EXPLOIT_MODELS=gemini-3.6-pro,gemini-3.6-flash
def models_for_role(role: str) -> list[str]:
    """Ordered model list configured for a role, or [] when the role is unset
    (the caller then uses the shared client's default models)."""
    raw = os.getenv(f"AEGIS_{role.upper()}_MODELS", "").strip()
    return [m.strip() for m in raw.split(",") if m.strip()]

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
