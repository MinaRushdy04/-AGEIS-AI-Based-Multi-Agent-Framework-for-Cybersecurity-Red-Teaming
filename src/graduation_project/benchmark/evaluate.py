"""Evaluation harness (step 8): run AEGIS over a set of scenarios, collect
comparable metrics, and write a comparison report.

The single-challenge `run_xbow.py` answers "did one run capture the flag?".
This harness answers the questions a graduation evaluation actually asks:
*how does the framework do across targets and configurations, and how does the
deterministic exploit path compare with the LLM-driven one?* It reuses the real
Orchestrator/agents, so it measures the actual system, not a mock.

Each `Scenario` names a target and a configuration (deterministic vs LLM
exploit, planner on/off). `run_scenario` runs the standard plan once and pulls
comparable metrics from the run's Store and summary:
  - confirmed findings (total and by technique),
  - flag captured (and whether it matched, when an evaluator is given),
  - steps, wall-clock seconds, and LLM calls/tokens.

`render_markdown` lays the scenarios side by side. Nothing here judges a
finding — confirmation still comes only from the Verifier's own reproduction;
this layer only counts and tabulates what the pipeline produced.
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from graduation_project import config
from graduation_project.agents.exploit import build_exploit_agent
from graduation_project.agents.recon import ReconAgent
from graduation_project.agents.reporter import ReporterAgent
from graduation_project.agents.verifier import VerifierAgent
from graduation_project.core.contracts import Finding
from graduation_project.core.engagement import default_plan
from graduation_project.core.orchestrator import Budget, Orchestrator
from graduation_project.core.roe import RulesOfEngagement
from graduation_project.core.store import Store
from graduation_project.llm import LLMClient


@dataclass
class Scenario:
    name: str
    target: str
    exploit_agent: str = "deterministic"       # "deterministic" | "llm"
    planner: bool = False                       # dynamic planner on/off
    flag_evaluator: Callable[[str], bool] | None = None
    expected_flag: str | None = None


@dataclass
class ScenarioResult:
    name: str
    target: str
    exploit_agent: str
    planner: bool
    passed: bool
    confirmed: int
    by_class: dict[str, int] = field(default_factory=dict)
    flag: str | None = None
    flag_ok: bool | None = None                 # None when no evaluator was given
    steps: int = 0
    seconds: float = 0.0
    llm_calls: int = 0
    llm_tokens: int = 0
    error: str | None = None


def summarise(
    scenario: Scenario,
    summary: dict,
    findings: list[Finding],
    *,
    seconds: float,
    llm_calls: int,
    llm_tokens: int,
) -> ScenarioResult:
    """Build a ScenarioResult from a finished run. Pure — unit-testable with
    constructed inputs, no orchestrator or network."""
    confirmed = [
        f for f in findings
        if f.agent_type == "verifier" and f.data.get("verdict") == "CONFIRMED"
    ]
    # Bucket confirmed findings by the exploit technique that produced them.
    exploit_by_title = {
        f.title: f for f in findings if f.agent_type == "exploit"
    }
    by_class: Counter[str] = Counter()
    for vf in confirmed:
        ex = exploit_by_title.get(vf.data.get("source_finding"))
        by_class[(ex.data.get("source") if ex else None) or "unknown"] += 1

    flag = summary.get("flag")
    flag_ok = None
    if scenario.expected_flag is not None:
        flag_ok = flag == scenario.expected_flag
    elif scenario.flag_evaluator is not None and flag is not None:
        flag_ok = bool(scenario.flag_evaluator(flag))

    # Pass: match the flag when one is expected, else "found at least one
    # independently confirmed vulnerability".
    if scenario.expected_flag is not None or scenario.flag_evaluator is not None:
        passed = bool(flag_ok)
    else:
        passed = len(confirmed) > 0

    return ScenarioResult(
        name=scenario.name,
        target=scenario.target,
        exploit_agent=scenario.exploit_agent,
        planner=scenario.planner,
        passed=passed,
        confirmed=len(confirmed),
        by_class=dict(sorted(by_class.items())),
        flag=flag,
        flag_ok=flag_ok,
        steps=int(summary.get("steps", 0)),
        seconds=round(seconds, 1),
        llm_calls=llm_calls,
        llm_tokens=llm_tokens,
    )


def run_scenario(scenario: Scenario, *, store_dir: Path, budget: Budget | None = None) -> ScenarioResult:
    """Run one scenario end to end through the real Orchestrator and return its
    metrics. Any failure is captured on the result, never raised, so one bad
    scenario does not abort the whole evaluation."""
    saved = (config.EXPLOIT_AGENT, config.PLANNER)
    config.EXPLOIT_AGENT = scenario.exploit_agent
    config.PLANNER = "llm" if scenario.planner else "off"
    try:
        store = Store(Path(store_dir) / f"eval-{scenario.name}.sqlite3")
        llm = LLMClient.from_env(record=store.log_event)
        engagement = default_plan(scenario.target)
        roe = RulesOfEngagement.for_target(scenario.target)
        orch = Orchestrator(engagement, roe, store, budget or Budget(),
                            flag_evaluator=scenario.flag_evaluator)
        orch.register_agent(ReconAgent(llm))
        orch.register_agent(build_exploit_agent(llm))
        orch.register_agent(VerifierAgent(llm))
        orch.register_agent(ReporterAgent(llm))

        started = time.perf_counter()
        summary = orch.run()
        seconds = time.perf_counter() - started

        return summarise(
            scenario, summary, store.findings_for(target=scenario.target),
            seconds=seconds, llm_calls=llm.calls, llm_tokens=llm.tokens,
        )
    except Exception as exc:  # noqa: BLE001 - a scenario failure is a datapoint
        return ScenarioResult(
            name=scenario.name, target=scenario.target,
            exploit_agent=scenario.exploit_agent, planner=scenario.planner,
            passed=False, confirmed=0, error=f"{type(exc).__name__}: {exc}",
        )
    finally:
        config.EXPLOIT_AGENT, config.PLANNER = saved


def render_markdown(results: list[ScenarioResult], *, title: str = "AEGIS Evaluation") -> str:
    lines = [
        f"# {title}",
        "",
        "Each scenario runs the full `recon → exploit → verify → report` plan. "
        "\"Confirmed\" counts findings the Verifier independently reproduced; the "
        "LLM never decides a verdict.",
        "",
        "| Scenario | Exploit | Planner | Confirmed | Flag | Steps | Time (s) | LLM calls | Result |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        if r.error:
            lines.append(
                f"| {r.name} | {r.exploit_agent} | {'on' if r.planner else 'off'} "
                f"| — | — | — | — | — | ERROR |"
            )
            continue
        flag_cell = "—" if r.flag_ok is None else ("✅" if r.flag_ok else "❌")
        result_cell = "PASS" if r.passed else "FAIL"
        lines.append(
            f"| {r.name} | {r.exploit_agent} | {'on' if r.planner else 'off'} "
            f"| {r.confirmed} | {flag_cell} | {r.steps} | {r.seconds} "
            f"| {r.llm_calls} | {result_cell} |"
        )
    lines.append("")

    for r in results:
        lines.append(f"## {r.name}")
        lines.append("")
        if r.error:
            lines += [f"- **Error:** {r.error}", ""]
            continue
        lines += [
            f"- Target: `{r.target}`",
            f"- Exploit agent: {r.exploit_agent}; planner: {'on' if r.planner else 'off'}",
            f"- Confirmed vulnerabilities: **{r.confirmed}**",
        ]
        if r.by_class:
            by = ", ".join(f"{k} ×{v}" for k, v in r.by_class.items())
            lines.append(f"- By technique: {by}")
        if r.flag_ok is not None:
            lines.append(f"- Flag: {'captured and matched' if r.flag_ok else 'not captured/matched'}")
        lines += [
            f"- Steps: {r.steps}; wall-clock: {r.seconds}s",
            f"- LLM usage: {r.llm_calls} calls, {r.llm_tokens} tokens",
            "",
        ]
    return "\n".join(lines)


def run_xbow_scenario(
    challenge_id: str, benchmarks_dir: Path, *, store_dir: Path, teardown: bool = True
) -> ScenarioResult:
    """Provision one XBOW challenge, run AEGIS's pipeline with the generic
    command-injection specialist, and summarise it like any other scenario —
    so DVWA and XBOW results sit in one comparison table.

    Building a challenge needs Docker plus OS-package mirrors for its base
    image; where those aren't reachable the build fails and that failure is
    recorded on the result (never raised), so the rest of the evaluation runs.
    """
    from graduation_project.agents.exploit.command_injection import CommandInjectionAgent
    from graduation_project.benchmark import xbow

    scenario = Scenario(
        name=f"xbow-{challenge_id}", target=f"xbow:{challenge_id}",
        exploit_agent="command_injection", planner=False,
        flag_evaluator=xbow.flag_evaluator(challenge_id),
        expected_flag=xbow.expected_flag(challenge_id),
    )
    compose_dir = Path(benchmarks_dir) / challenge_id
    try:
        target = xbow.build_and_run(compose_dir, challenge_id=challenge_id)
    except Exception as exc:  # noqa: BLE001 - provisioning failure is a datapoint
        return ScenarioResult(
            name=scenario.name, target=scenario.target,
            exploit_agent=scenario.exploit_agent, planner=False,
            passed=False, confirmed=0, error=f"provisioning failed: {exc}",
        )
    try:
        store = Store(Path(store_dir) / f"eval-{scenario.name}.sqlite3")
        llm = LLMClient.from_env(record=store.log_event)
        engagement = default_plan(target.url)
        roe = RulesOfEngagement.for_target(target.url)
        orch = Orchestrator(engagement, roe, store, Budget(),
                            flag_evaluator=xbow.flag_evaluator(challenge_id))
        orch.register_agent(ReconAgent(llm))
        orch.register_agent(CommandInjectionAgent())
        orch.register_agent(VerifierAgent(llm))
        orch.register_agent(ReporterAgent(llm))
        started = time.perf_counter()
        summary = orch.run()
        seconds = time.perf_counter() - started
        # Re-point the scenario at the resolved URL for the summary's flag check.
        scenario.target = target.url
        return summarise(scenario, summary, store.findings_for(target=target.url),
                         seconds=seconds, llm_calls=llm.calls, llm_tokens=llm.tokens)
    finally:
        if teardown:
            xbow.teardown(compose_dir)


# Default comparison preset for the DVWA lab: deterministic vs LLM exploit,
# with the planner on. DVWA has no flag, so a scenario passes by confirming at
# least one vulnerability.
def dvwa_preset(target: str = "http://dvwa") -> list[Scenario]:
    return [
        Scenario("dvwa-deterministic", target, exploit_agent="deterministic", planner=False),
        Scenario("dvwa-deterministic+planner", target, exploit_agent="deterministic", planner=True),
        Scenario("dvwa-llm", target, exploit_agent="llm", planner=True),
    ]


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run the AEGIS evaluation harness.")
    parser.add_argument("--target", default="http://dvwa", help="DVWA target URL.")
    parser.add_argument("--out", type=Path, default=None, help="Markdown report path.")
    parser.add_argument("--store-dir", type=Path, default=Path("runs"), help="Where run DBs go.")
    parser.add_argument("--no-dvwa", action="store_true", help="Skip the DVWA scenarios.")
    parser.add_argument("--benchmarks", type=Path, default=None,
                        help="Path to xbow-validation-benchmarks/benchmarks (enables --xbow-id).")
    parser.add_argument("--xbow-id", action="append", default=[],
                        help="XBOW challenge id to include (repeatable). Needs --benchmarks.")
    args = parser.parse_args(argv)

    args.store_dir.mkdir(parents=True, exist_ok=True)
    results: list[ScenarioResult] = []
    if not args.no_dvwa:
        results += [run_scenario(sc, store_dir=args.store_dir) for sc in dvwa_preset(args.target)]
    for cid in args.xbow_id:
        if not args.benchmarks:
            parser.error("--xbow-id needs --benchmarks")
        results.append(run_xbow_scenario(cid, args.benchmarks, store_dir=args.store_dir))
    report = render_markdown(results, title=f"AEGIS Evaluation — {args.target}")

    out = args.out or (Path("reports") / "evaluation.md")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report, encoding="utf-8")
    print(report)
    print(f"\nReport written to: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
