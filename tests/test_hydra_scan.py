"""Regression test for the hydra wrapper's command construction.

Covers a bug where `run_hydra_bruteforce` referenced an undefined name
(`fail_text`) when building hydra's http-get-form argument, which raised
NameError on every real call and was silently masked by the Exploit agent's
bare `except Exception: creds = []` fallback. This test builds the command
without actually invoking hydra (so it runs with or without hydra installed)
and asserts the success-condition syntax is well-formed.
"""

from __future__ import annotations

from unittest.mock import patch

from graduation_project.agents.exploit.hydra_scan import (
    DEFAULT_SUCCESS,
    run_hydra_bruteforce,
)


def test_run_hydra_bruteforce_builds_command_without_nameerror():
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd

        class _Proc:
            stdout = ""

        return _Proc()

    with patch("graduation_project.agents.exploit.hydra_scan.shutil.which", return_value="/usr/bin/hydra"), \
         patch("graduation_project.agents.exploit.hydra_scan.subprocess.run", side_effect=fake_run):
        run_hydra_bruteforce(
            "http://dvwa/vulnerabilities/brute/",
            cookie="PHPSESSID=abc; security=low",
            username="admin",
            passwords=["password"],
        )

    # The http-get-form argument is always the last element of the argv list.
    form = captured["cmd"][-1]
    assert f"S={DEFAULT_SUCCESS}" in form
    assert "F=" not in form  # no leftover failure-condition syntax
    assert r"H=Cookie\: PHPSESSID=abc; security=low" in form
