"""Attack-skills library: one knowledge file per vulnerability class.

Decepticon gives each agent a set of "skills" — short playbooks it can load for
the task in front of it instead of carrying every technique in one giant prompt.
This is AEGIS's version: `skills/<vuln_class>.md`, one per attack class the
Exploit agent can test (the names line up with
`agents/exploit/agent.ATTACK_CATEGORIES` and the planner's `vuln_class`).

Each file is plain Markdown with a small header block, then sections:

    # Human Title
    cwe: CWE-89
    mitre: T1190
    severity: high
    summary: One line on what the weakness is.

    ## Where it lives
    ## How to test (non-destructive)
    ## How to confirm
    ## DVWA notes
    ## Remediation

The point of a per-class file is that an agent loads ONLY the skill for the
class it is working on (see LLMExploitAgent), not all of them — so the model
gets focused, relevant guidance and a small prompt. The planner reads just the
one-line summaries (`index()`), never the bodies. The Reporter can reuse a
skill's header (cwe/remediation) so every confirmed class gets a real writeup.

Loading never raises for a missing or malformed file: a missing skill returns
None and the caller carries on, so the knowledge base is additive and optional.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

log = logging.getLogger(__name__)

SKILLS_DIR = Path(__file__).resolve().parents[2] / "skills"

_HEADER_FIELDS = ("cwe", "mitre", "severity", "summary")


@dataclass(frozen=True)
class Skill:
    vuln_class: str
    title: str
    cwe: list[str]
    mitre: list[str]
    severity: str
    summary: str
    body: str          # the Markdown sections (everything after the header)
    text: str          # the whole file, for injecting into a prompt

    def section(self, heading: str) -> str:
        """Return the text of the `## <heading>` section, or "" if absent.
        Used by the Reporter to pull a class's remediation guidance."""
        want = heading.strip().lower()
        out: list[str] = []
        capturing = False
        for line in self.body.splitlines():
            if line.startswith("## "):
                capturing = line[3:].strip().lower() == want
                continue
            if capturing:
                out.append(line)
        return "\n".join(out).strip()


def _skill_path(vuln_class: str) -> Path:
    # Guard against anything but a bare class name reaching the filesystem.
    name = (vuln_class or "").strip()
    if not name or "/" in name or "\\" in name or "." in name:
        return SKILLS_DIR / "__invalid__.md"
    return SKILLS_DIR / f"{name}.md"


@lru_cache(maxsize=None)
def load_skill(vuln_class: str) -> Skill | None:
    """Read and parse ONE skill by class name. None if it does not exist."""
    path = _skill_path(vuln_class)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return None
    return _parse(vuln_class, raw)


def _parse(vuln_class: str, raw: str) -> Skill:
    lines = raw.splitlines()
    title = vuln_class
    if lines and lines[0].startswith("# "):
        title = lines[0][2:].strip()
        lines = lines[1:]

    fields: dict[str, str] = {}
    body_start = 0
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            continue
        key, sep, value = stripped.partition(":")
        if sep and key.strip().lower() in _HEADER_FIELDS:
            fields[key.strip().lower()] = value.strip()
            body_start = i + 1
        elif stripped.startswith("#"):  # reached the first section heading
            break
        else:
            break

    body = "\n".join(lines[body_start:]).strip()
    return Skill(
        vuln_class=vuln_class,
        title=title,
        cwe=_split(fields.get("cwe", "")),
        mitre=_split(fields.get("mitre", "")),
        severity=fields.get("severity", "").lower(),
        summary=fields.get("summary", ""),
        body=body,
        text=raw.strip(),
    )


def _split(value: str) -> list[str]:
    return [p.strip() for p in value.replace(";", ",").split(",") if p.strip()]


def available() -> list[str]:
    """Class names that have a skill file, sorted."""
    try:
        return sorted(p.stem for p in SKILLS_DIR.glob("*.md"))
    except OSError:
        return []


def index() -> list[tuple[str, str]]:
    """(vuln_class, one-line summary) for every available skill — the cheap
    catalogue the planner is shown, without any skill body."""
    out: list[tuple[str, str]] = []
    for name in available():
        skill = load_skill(name)
        if skill is not None:
            out.append((name, skill.summary or skill.title))
    return out
