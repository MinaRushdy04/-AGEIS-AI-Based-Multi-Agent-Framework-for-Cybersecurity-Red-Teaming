"""Get the DVWA lab target ready before an engagement.

    python -m graduation_project.lab_setup

A fresh DVWA container has no database until someone presses "Create / Reset
Database" on /setup.php, and until then every login fails, so every exploit
probe silently finds nothing. This waits for DVWA, and presses that button only
if the default login doesn't work yet; an existing database is left alone.

This is lab provisioning, not testing: it talks to DVWA directly.
"""

from __future__ import annotations

import http.cookiejar
import re
import sys
import time
import urllib.parse
import urllib.request

TARGET = "http://dvwa"
_TOKEN = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", re.I)


class _Browser:
    """Minimal cookie-keeping client."""

    def __init__(self, base: str) -> None:
        self.base = base.rstrip("/")
        jar = urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        # The lab is always reached directly, never through a proxy.
        self._opener = urllib.request.build_opener(jar, urllib.request.ProxyHandler({}))

    def open(self, path: str, form: dict[str, str] | None = None) -> str:
        data = urllib.parse.urlencode(form).encode() if form else None
        with self._opener.open(f"{self.base}{path}", data=data, timeout=30) as resp:
            return resp.read().decode("utf-8", "replace")

    def submit(self, path: str, form: dict[str, str]) -> str:
        token = _TOKEN.search(self.open(path))
        return self.open(path, {**form, "user_token": token.group(1) if token else ""})


def can_log_in(base: str) -> bool:
    page = _Browser(base).submit(
        "/login.php", {"username": "admin", "password": "password", "Login": "Login"}
    )
    return "logout.php" in page


def prepare(base: str = TARGET, wait_s: int = 120) -> str:
    """Return a one-line status, or raise RuntimeError if DVWA can't be readied."""
    deadline = time.monotonic() + wait_s
    created = False
    problem = "no response"
    while time.monotonic() < deadline:
        try:
            if can_log_in(base):
                return "database created" if created else "already set up"
            _Browser(base).submit("/setup.php", {"create_db": "Create / Reset Database"})
            created = True
            problem = "login still fails after creating the database"
        except OSError as exc:  # web server or MySQL is still starting
            problem = str(exc)
        time.sleep(3)
    raise RuntimeError(f"DVWA at {base} is not ready after {wait_s}s: {problem}")


def main() -> int:
    try:
        print(f"DVWA   : {prepare()}")
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
