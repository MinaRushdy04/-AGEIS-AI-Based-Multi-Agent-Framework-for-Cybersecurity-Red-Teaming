"""Generic web tools for the LLM agent, bound to one authorized target.

Unlike the deterministic ExploitAgent, these tools know nothing about DVWA:
the model uses them to explore and test any in-scope web target. Every tool
builds its URL from the FIXED target base plus a relative path the model
supplies, so the model cannot aim a request at another host; the sandbox's
RoE check is the second, authoritative line of defense.

All HTTP goes through core/sandbox.run_tool (curl), so the Exec API whitelist
and plan/roe.json bound every request.
"""

from __future__ import annotations

from urllib.parse import quote, urlencode, urljoin

from graduation_project.agents.exploit.command_injection import _FormParser
from graduation_project.agents.exploit.sqlmap_scan import run_sqlmap_scan
from graduation_project.core.sandbox import run_tool
from graduation_project.llm.loop import Tool


def _rel(base: str, path: str) -> str:
    """Resolve a model-supplied path against the target, keeping the host."""
    return urljoin(base.rstrip("/") + "/", str(path or "").lstrip("/"))


def _curl(args: list[str], timeout: int = 20) -> str:
    try:
        run = run_tool(["curl", "-s", "-S", "-i", "--max-time", str(timeout), *args], timeout + 5)
    except Exception as exc:
        return f"[request failed] {type(exc).__name__}: {exc}"
    return run.stdout or run.stderr or "(empty response)"


def _http_get(base: str, cookie: str, args: dict) -> str:
    url = _rel(base, args.get("path", ""))
    if args.get("query"):
        url += ("&" if "?" in url else "?") + str(args["query"])
    return _curl([*(["-H", f"Cookie: {cookie}"] if cookie else []), url])


def _http_post(base: str, cookie: str, args: dict) -> str:
    url = _rel(base, args.get("path", ""))
    body = args.get("body", "")
    if isinstance(body, dict):
        body = urlencode(body)
    return _curl([*(["-H", f"Cookie: {cookie}"] if cookie else []), "--data", str(body), url])


def _list_forms(base: str, cookie: str, args: dict) -> str:
    page = _http_get(base, cookie, args)
    parser = _FormParser()
    try:
        parser.feed(page)
    except Exception:
        pass
    if not parser.forms:
        return "No HTML forms found on that page."
    lines = []
    for i, f in enumerate(parser.forms, 1):
        lines.append(
            f"form {i}: method={f.method.upper()} action={f.action or '(self)'} "
            f"inputs={f.text_inputs} hidden={list(f.hidden)}"
        )
    return "\n".join(lines)


def _sqlmap(base: str, cookie: str, args: dict) -> str:
    param = args.get("parameter") or "id"
    url = _rel(base, args.get("path", ""))
    if args.get("query"):
        url += ("&" if "?" in url else "?") + str(args["query"])
    try:
        points = run_sqlmap_scan(url, cookie=cookie, parameter=param)
    except Exception as exc:
        return f"[sqlmap failed] {type(exc).__name__}: {exc}"
    if not points:
        return f"sqlmap did not confirm injection on {param!r}."
    return "\n".join(p.as_text() for p in points)


def web_tools(base: str, cookie: str = "") -> list[Tool]:
    """The toolset for one target. `cookie` is sent on every request when the
    caller has an authenticated session; otherwise requests are anonymous."""
    return [
        Tool("http_get",
             'Fetch a page. args: {"path": "/vulnerabilities/sqli/", "query": "id=1&Submit=Submit"}. '
             "Returns status line, headers and body.",
             lambda a: _http_get(base, cookie, a)),
        Tool("http_post",
             'Submit a form. args: {"path": "/login.php", "body": "username=admin&password=x&Login=Login"}.',
             lambda a: _http_post(base, cookie, a)),
        Tool("list_forms",
             'List the HTML forms on a page (method, action, field names). args: {"path": "/"}.',
             lambda a: _list_forms(base, cookie, a)),
        Tool("sqlmap",
             'Run sqlmap (detection only) on one parameter. '
             'args: {"path": "/vulnerabilities/sqli/", "query": "id=1&Submit=Submit", "parameter": "id"}.',
             lambda a: _sqlmap(base, cookie, a)),
    ]


__all__ = ["web_tools", "quote"]
