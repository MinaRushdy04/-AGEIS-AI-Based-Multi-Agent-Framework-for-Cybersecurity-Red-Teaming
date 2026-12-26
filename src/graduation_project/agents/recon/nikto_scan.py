"""nikto wrapper: web-specific scan for exposed paths, outdated software,
and other findings nikto reports. Uses nikto's own JSON output format so
parsing doesn't depend on screen-scraping plain text, with a plain-text
fallback for nikto builds whose `-Format json` is missing or broken.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from graduation_project.core.sandbox import ToolUnavailable, run_tool


@dataclass
class NiktoFinding:
    item_id: str
    url: str
    message: str


def run_nikto_scan(target_url: str, timeout: int = 300) -> list[NiktoFinding]:
    out_name = "nikto_out.json"
    # -maxtime makes nikto stop and still write its results before our own
    # timeout would kill it and lose them.
    base_cmd = ["nikto", "-h", target_url, "-ask", "no", "-maxtime", f"{int(timeout * 0.8)}s"]
    proc = run_tool(
        [*base_cmd, "-Format", "json", "-o", out_name], timeout=timeout, collect=[out_name]
    )
    try:
        return _parse_nikto_json(proc.files.get(out_name, ""))
    except json.JSONDecodeError:
        pass

    # Some builds have no JSON support, and nikto 2.5.0 crashes at its first
    # finding while writing JSON. Both leave the scan unfinished, so run it
    # again with plain text output.
    proc = run_tool(base_cmd, timeout=timeout)
    if not proc.stdout.strip():
        detail = proc.stderr.strip() or f"nikto exited {proc.returncode} with no output"
        raise RuntimeError(detail)
    return _parse_nikto_text(proc.stdout)


def _parse_nikto_json(raw: str) -> list[NiktoFinding]:
    data = json.loads(raw)

    # Nikto's JSON shape has varied across versions: sometimes a single
    # object with a "vulnerabilities" list, sometimes a bare list of scans.
    entries: list[dict] = []
    if isinstance(data, dict):
        entries.extend(data.get("vulnerabilities", []))
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                entries.extend(item.get("vulnerabilities", [item]))

    findings = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        findings.append(
            NiktoFinding(
                item_id=str(entry.get("id", "")),
                url=str(entry.get("url", "")),
                message=str(entry.get("msg", entry.get("message", ""))).strip(),
            )
        )
    return findings


# "+ [750500] /docs/: Directory indexing found." -> id, url "/docs/", message.
# nikto 2.5 prints no id, and some lines have no url.
_TEXT_LINE_RE = re.compile(r"^\+\s+(?:\[(?P<id>\d+)\]\s+)?(?:(?P<url>/\S*):\s+)?(?P<msg>.+)$")
# Lines about the scan itself rather than the target.
_TEXT_NOISE_RE = re.compile(
    r"^\+ (?:Target |Platform:|Start Time|End Time|ERROR|\d+ requests:|\d+ host\(s\) tested)"
)


def _parse_nikto_text(text: str) -> list[NiktoFinding]:
    findings = []
    for line in text.splitlines():
        line = line.strip()
        match = _TEXT_LINE_RE.match(line)
        if not match or _TEXT_NOISE_RE.match(line):
            continue
        is_banner = line.startswith("+ Server:")
        findings.append(
            NiktoFinding(
                item_id="server-banner" if is_banner else match.group("id") or "",
                url=match.group("url") or "",
                message=match.group("msg").strip(),
            )
        )
    return findings
