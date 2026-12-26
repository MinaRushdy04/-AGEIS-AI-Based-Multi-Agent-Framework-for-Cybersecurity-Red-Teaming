"""The single place agents run external tools.

With SANDBOX_URL set (the Compose lab), every command is sent to the sandbox's
Exec API, so the whitelist and the machine RoE in exec_server.py apply to it.
Without it, the tool runs as a local subprocess, which is only meant for
development and for the XBOW runner on the host.

Files: `files` are written to a throwaway working directory before the command
starts, and `collect` names files to read back from it afterwards. Commands
refer to them by bare filename, which works the same locally and remotely.
"""

from __future__ import annotations

import json
import logging
import os
import shlex
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger(__name__)

# Extra time for the HTTP round trip, so the sandbox reports a tool timeout
# itself instead of the connection dropping first.
_HTTP_GRACE_S = 15


class ToolUnavailable(Exception):
    """The tool is not installed, or the sandbox that runs it is unreachable."""


class CommandRejected(RuntimeError):
    """The Exec API refused the command (whitelist, RoE, or bad token)."""


@dataclass
class ToolRun:
    stdout: str
    stderr: str
    returncode: int | None
    files: dict[str, str] = field(default_factory=dict)


def run_tool(
    argv: list[str],
    timeout: int,
    files: Mapping[str, str] | None = None,
    collect: Iterable[str] = (),
) -> ToolRun:
    """Run one command. Raises ToolUnavailable, CommandRejected, or
    RuntimeError on a timeout. A non-zero exit code is returned, not raised."""
    url = os.environ.get("SANDBOX_URL", "").strip()
    if url:
        return _run_remote(url, argv, timeout, dict(files or {}), list(collect))
    return _run_local(argv, timeout, dict(files or {}), list(collect))


def _run_local(
    argv: list[str], timeout: int, files: dict[str, str], collect: list[str]
) -> ToolRun:
    if shutil.which(argv[0]) is None:
        raise ToolUnavailable(f"{argv[0]} is not installed on this host")
    with tempfile.TemporaryDirectory(prefix="aegis-") as tmp:
        for name, content in files.items():
            (Path(tmp) / name).write_text(content, encoding="utf-8")
        try:
            proc = subprocess.run(
                argv, capture_output=True, text=True, errors="replace",
                timeout=timeout, cwd=tmp, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"{argv[0]} timed out after {timeout}s") from exc
        collected = {
            name: (Path(tmp) / name).read_text(encoding="utf-8", errors="replace")
            for name in collect
            if (Path(tmp) / name).is_file()
        }
    return ToolRun(proc.stdout, proc.stderr, proc.returncode, collected)


def _run_remote(
    url: str, argv: list[str], timeout: int, files: dict[str, str], collect: list[str]
) -> ToolRun:
    body = {
        "command": shlex.join(argv),
        "timeout": timeout,
        "files": files,
        "collect": collect,
    }
    headers = {"Content-Type": "application/json"}
    token = os.environ.get("SANDBOX_TOKEN", "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        f"{url.rstrip('/')}/execute", data=json.dumps(body).encode(), headers=headers
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout + _HTTP_GRACE_S) as resp:
            result = json.load(resp)
    except urllib.error.HTTPError as exc:
        detail = _error_detail(exc)
        # Logged here because some probes turn any failure into "no response",
        # which would otherwise look like "not vulnerable".
        log.warning("Sandbox refused %s (HTTP %s): %s", argv[0], exc.code, detail)
        raise CommandRejected(f"sandbox refused {argv[0]}: {detail}") from exc
    except OSError as exc:  # URLError, refused connection, socket timeout
        log.warning("Sandbox at %s is unreachable: %s", url, exc)
        raise ToolUnavailable(f"sandbox at {url} is unreachable: {exc}") from exc

    if result.get("not_found"):
        raise ToolUnavailable(f"{argv[0]} is not installed in the sandbox")
    if result.get("timed_out"):
        raise RuntimeError(f"{argv[0]} timed out after {timeout}s")
    return ToolRun(
        result["stdout"], result["stderr"], result.get("exit_code"), result.get("files", {})
    )


def _error_detail(exc: urllib.error.HTTPError) -> str:
    try:
        return str(json.load(exc)["detail"])
    except (ValueError, KeyError, TypeError):
        return exc.reason
