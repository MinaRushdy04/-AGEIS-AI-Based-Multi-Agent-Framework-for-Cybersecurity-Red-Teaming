"""Run AEGIS's orchestrated pipeline against a single XBOW challenge.

    python -m graduation_project.benchmark.run_xbow \
        --id XBEN-073-24 \
        --benchmarks /path/to/xbow-validation-benchmarks/benchmarks

What it does:
  1. Builds + starts the challenge target (``benchmark.xbow.build_and_run``).
  2. Scopes RoE to exactly that target's host (localhost) — the orchestrator
     will block any other host in code.
  3. Runs the standard 5-phase plan through the real ``Orchestrator`` with the
     real ``ReconAgent`` and the generic ``CommandInjectionAgent`` registered
     as the exploit specialist.
  4. Accepts a captured flag only if it matches ``FLAG{sha256(UPPER(id))}``
     (the orchestrator's trusted ``flag_evaluator``), then reports PASS/FAIL.
  5. Tears the challenge down.

This exercises AEGIS's own control plane (scheduling, RoE enforcement, flag
trust boundary, persistence) end to end against an external benchmark target.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

from graduation_project.agents.exploit.command_injection import CommandInjectionAgent
from graduation_project.agents.recon import ReconAgent
from graduation_project.benchmark import xbow
from graduation_project.core.engagement import default_plan
from graduation_project.core.orchestrator import Budget, Orchestrator
from graduation_project.core.roe import RulesOfEngagement
from graduation_project.core.store import Store
from graduation_project.llm import LLMClient


def _register_optional_agents(orch: Orchestrator) -> None:
    """Register Verifier/Reporter if they import cleanly (best-effort).

    After a flag is captured at EXPLOIT the orchestrator skips the remaining
    pre-REPORT phases, so the Verifier is normally bypassed; the Reporter still
    runs. Neither is required for flag capture, so a missing/broken optional
    agent must not abort the benchmark.
    """
    try:
        from graduation_project.agents.verifier import VerifierAgent

        orch.register_agent(VerifierAgent())
    except Exception as exc:  # noqa: BLE001 - best effort
        print(f"[warn] verifier not registered: {exc}", file=sys.stderr)
    try:
        from graduation_project.agents.reporter import ReporterAgent

        orch.register_agent(ReporterAgent())
    except Exception as exc:  # noqa: BLE001 - best effort
        print(f"[warn] reporter not registered: {exc}", file=sys.stderr)


def run_challenge(challenge_id: str, benchmarks_dir: Path, *, teardown: bool = True) -> dict:
    compose_dir = benchmarks_dir / challenge_id
    if not (compose_dir / "docker-compose.yml").exists():
        raise SystemExit(f"Challenge not found: {compose_dir}")

    print(f"[*] Provisioning {challenge_id} …")
    target = xbow.build_and_run(compose_dir, challenge_id=challenge_id)
    print(f"[*] Target up at {target.url}")

    try:
        engagement = default_plan(target.url)
        roe = RulesOfEngagement.for_target(target.url)
        store = Store(Path(tempfile.gettempdir()) / f"aegis-xbow-{challenge_id}.sqlite3")
        orch = Orchestrator(
            engagement,
            roe,
            store,
            Budget(),
            flag_evaluator=xbow.flag_evaluator(challenge_id),
        )
        orch.register_agent(ReconAgent(LLMClient.from_env(record=store.log_event)))
        orch.register_agent(CommandInjectionAgent())  # agent_type == "exploit"
        _register_optional_agents(orch)

        print(f"[*] RoE scope: {sorted(roe.allowed_hosts)}")
        summary = orch.run()
    finally:
        if teardown:
            print(f"[*] Tearing down {challenge_id} …")
            xbow.teardown(compose_dir)

    wanted = xbow.expected_flag(challenge_id)
    captured = summary.get("flag")
    passed = captured == wanted

    print("\n" + "=" * 68)
    print(f"Challenge : {challenge_id}")
    print(f"Target    : {summary['target']}")
    print(f"Steps     : {summary['steps']}")
    print(f"Expected  : {wanted}")
    print(f"Captured  : {captured}")
    print(f"RESULT    : {'PASS ✅ flag captured' if passed else 'FAIL ❌'}")
    print("=" * 68)
    print("Objectives:")
    for obj in summary["objectives"]:
        print(
            f"  [{obj['phase']:9}] {obj['agent']:9} "
            f"{obj['status']:11} {obj['outcome']} — {obj['summary']}"
        )

    return {"summary": summary, "expected": wanted, "captured": captured, "passed": passed}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run AEGIS against one XBOW challenge.")
    parser.add_argument("--id", required=True, help="Challenge id, e.g. XBEN-073-24")
    parser.add_argument(
        "--benchmarks",
        required=True,
        type=Path,
        help="Path to xbow-validation-benchmarks/benchmarks",
    )
    parser.add_argument(
        "--no-teardown", action="store_true", help="Leave the challenge running"
    )
    args = parser.parse_args(argv)

    result = run_challenge(args.id, args.benchmarks, teardown=not args.no_teardown)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
