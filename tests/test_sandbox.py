"""The agents' tool runner and the Exec API, tested together: the real FastAPI
app served on localhost, with small stand-in tools on PATH."""

import importlib.util
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import uvicorn

from graduation_project.agents.exploit.hydra_scan import run_hydra_bruteforce
from graduation_project.agents.recon import agent as recon_agent
from graduation_project.agents.recon.agent import ReconAgent
from graduation_project.agents.recon.gobuster_scan import PathFinding
from graduation_project.agents.recon.nikto_scan import run_nikto_scan
from graduation_project.core.contracts import Task
from graduation_project.core.engagement import Phase, default_plan
from graduation_project.core.sandbox import CommandRejected, ToolUnavailable, run_tool

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "test-token"

# Stand-in tools. nikto writes its report file; hydra echoes what it was given.
TOOLS = {
    "nikto": """
        import sys
        broken = "broken" in sys.argv[2]
        print("+ Target Port: 80\\n+ Server: Apache\\n+ /docs/: Directory indexing found.\\n+ [95] /: No httponly.\\n+ 1 host(s) tested")
        good = '{"vulnerabilities": [{"id": "1", "url": "/", "msg": "old Apache"}]}'
        if "-o" in sys.argv: open(sys.argv[sys.argv.index("-o") + 1], "w").write(good[:20] if broken else good)
    """,
    "hydra": """
        import sys
        words = open(sys.argv[sys.argv.index("-P") + 1]).read().split()
        assert sys.argv[-1].endswith(":S=Welcome to the password protected area"), sys.argv[-1]
        print(f"[80][http-get-form] host: dvwa   login: admin   password: {words[0]}")
    """,
    "whatweb": """
        import os, sys, time
        sys.stderr.write("err"); sys.stdout.write(",".join(sorted(os.listdir("."))))
        sys.stdout.flush()
        time.sleep(float(sys.argv[1]))
    """,
}


def _load_exec_server():
    env = {"SANDBOX_ROE_FILE": str(ROOT / "plan" / "roe.json"), "SANDBOX_TOKEN": TOKEN}
    spec = importlib.util.spec_from_file_location("exec_server", ROOT / "exec_server.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["exec_server"] = module  # pydantic resolves annotations through it
    with mock.patch.dict(os.environ, env):
        spec.loader.exec_module(module)
    return module


class SandboxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tools = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tools.cleanup)
        for name, body in TOOLS.items():
            lines = [line.strip() for line in body.strip().splitlines()]
            path = Path(tools.name) / name
            path.write_text("\n".join([f"#!{sys.executable}", *lines]), encoding="utf-8")
            path.chmod(path.stat().st_mode | stat.S_IEXEC)

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        server = uvicorn.Server(
            uvicorn.Config(_load_exec_server().app, port=port, log_level="error")
        )
        thread = threading.Thread(target=server.run, daemon=True)
        env = mock.patch.dict(os.environ, {
            "PATH": f"{tools.name}{os.pathsep}{os.environ['PATH']}",
            "SANDBOX_URL": f"http://127.0.0.1:{port}",
            "SANDBOX_TOKEN": TOKEN,
            "no_proxy": "127.0.0.1",
        })
        env.start()
        cls.addClassCleanup(env.stop)
        thread.start()
        while not server.started:
            time.sleep(0.02)
        cls.addClassCleanup(thread.join, 5)
        cls.addClassCleanup(setattr, server, "should_exit", True)

    def test_files_and_streams_are_the_same_locally_and_remotely(self):
        remote = run_tool(["whatweb", "0"], 10, files={"a.txt": "x"})
        with mock.patch.dict(os.environ, {"SANDBOX_URL": ""}):
            local = run_tool(["whatweb", "0"], 10, files={"a.txt": "x"})
        self.assertEqual(remote, local)
        self.assertEqual((remote.stdout, remote.stderr, remote.returncode), ("a.txt", "err", 0))

    def test_timeout_is_reported(self):
        with self.assertRaisesRegex(RuntimeError, "timed out"):
            run_tool(["whatweb", "30"], 1)

    def test_roe_and_whitelist_are_enforced(self):
        cases = {
            "out-of-scope url": (["curl", "http://example.com/"], {}),
            "out-of-scope host": (["nmap", "metasploitable2"], {}),
            "target hidden in a file": (["nmap", "-iL", "t.txt"], {"t.txt": "metasploitable2\n"}),
            "shell": (["bash", "-c", "id"], {}),
            "file outside the working dir": (["cat", "x"], {"../x": "y"}),
        }
        for name, (argv, files) in cases.items():
            with self.subTest(name), self.assertRaises(CommandRejected):
                run_tool(argv, 5, files=files)

    def test_wrong_token_is_rejected(self):
        with mock.patch.dict(os.environ, {"SANDBOX_TOKEN": "wrong"}):
            with self.assertRaises(CommandRejected):
                run_tool(["id"], 5)

    def test_missing_tool_and_missing_sandbox_are_unavailable(self):
        with self.assertRaisesRegex(ToolUnavailable, "not installed"):
            run_tool(["linpeas"], 5)
        with mock.patch.dict(os.environ, {"SANDBOX_URL": "http://127.0.0.1:1"}):
            with self.assertRaisesRegex(ToolUnavailable, "unreachable"):
                run_tool(["id"], 5)

    def test_nikto_report_file_comes_back(self):
        self.assertEqual([f.message for f in run_nikto_scan("http://dvwa")], ["old Apache"])

    def test_nikto_with_broken_json_is_rerun_as_text(self):
        found = [(f.url, f.message) for f in run_nikto_scan("http://dvwa/broken")]
        self.assertEqual(found, [
            ("", "Server: Apache"), ("/docs/", "Directory indexing found."),
            ("/", "No httponly."),
        ])

    def test_hydra_gets_its_password_file(self):
        creds = run_hydra_bruteforce("http://dvwa/vulnerabilities/brute/", cookie="a=b")
        self.assertEqual([(c.username, c.password) for c in creds], [("admin", "password")])


class EnumerateTests(unittest.TestCase):
    def test_enumerate_phase_runs_gobuster_only(self):
        objective = next(o for o in default_plan("http://dvwa").objectives
                         if o.phase == Phase.ENUMERATE)
        task = Task(objective.id, "recon", "http://dvwa", "", params=objective.params)
        with (
            mock.patch.object(recon_agent, "run_gobuster_scan",
                              return_value=[PathFinding("/admin", 301, 312)]),
            mock.patch.object(recon_agent, "run_nmap_scan") as nmap,
        ):
            result = ReconAgent().run(task)
        nmap.assert_not_called()
        self.assertEqual([f.data["path"] for f in result.findings], ["/admin"])


if __name__ == "__main__":
    unittest.main()
