# Implementation Status

This file exists per the project's own `SKILL.md` instruction ("On first
repository access, create or update a concise `IMPLEMENTATION_STATUS.md`
with actual files, commit IDs, implemented features, tests, and deviations
from the design"). It records what is actually true of the code as of the
commit below — not aspiration, not the original proposal, not the reference
architecture. Distinguish **[DONE]** (implemented and tested/verified),
**[SCOPE]** (a deliberate decision, not a gap), and **[OPEN]** (genuinely
unresolved) the same way `SKILL.md` tags `[DECIDED]/[PROPOSED]/[OPEN]`.

**Baseline commit:** `b31d408` (`feat(exploit): DVWA full-vuln-suite sweep`)
**This status reflects:** the branch built on top of that commit, which
fixes a tooling bug, removes dead/duplicate files, closes the end-to-end
execution gap, and brings the docs in line with the code (see commits on
this branch for the itemized diff).

## [DONE] — implemented, tested, and now runnable end-to-end

- `core/contracts.py`, `core/outcomes.py` — `Finding`/`Task`/`AgentResult`/
  `Agent` protocol, `Outcome` enum. Stable foundation, unit-tested indirectly
  via `tests/test_store.py` and `tests/test_flag_verification.py`.
- `core/engagement.py` — phase-ordered, dependency-aware objective
  scheduling. The plan is a **static** list of 5 objectives built once at
  engagement start (`default_plan()`); nothing currently mutates it at
  runtime. See "Dynamic planning" under Open below.
- `core/roe.py` + `plan/roe.json` — scope allowlist loaded from one
  reviewed file, enforced by the orchestrator *and* independently
  re-checked inside every agent. Unit-tested (`tests/test_roe_enforcement.py`).
- `core/orchestrator.py` — deterministic (non-LLM) scheduler: builds a
  fresh `Task` per objective, enforces RoE before dispatch, isolates agent
  exceptions, retries transient outcomes within budget, fast-forwards to
  REPORT on an accepted flag. Unit-tested.
- `core/store.py` — SQLite event/finding log, scoped per run. Unit-tested.
- `core/report_schema.py` — `ReportFinding` schema + `validate_finding()`
  (CVSS-aligned severity, confidence-gates-severity rule, reproduction +
  negative-control requirement for non-informational findings).
- `core/attack_map.py` — source-tag -> MITRE ATT&CK technique lookup.
- `agents/recon/agent.py` — nmap, nikto, header_check, plus a
  scope-re-validated, GET-only LLM suggestion step (Gemini proposes passive
  paths only; it can never submit forms or run exploits).
- `agents/exploit/agent.py` — all 12 DVWA vulnerability classes (SQLi,
  blind SQLi, LFI, brute force, reflected/stored/DOM XSS, command
  injection, weak sessions, weak CSP, file upload, CSRF), each
  non-destructive with a negative control. Exposes `resend_payload()` for
  reuse by the Verifier (no duplicated attack-sending code).
- `agents/verifier/agent.py` — independently re-sends the recorded payload
  via the Exploit agent's own sender and compares the fresh response
  against a `success_indicator`/timing threshold before marking
  CONFIRMED/REJECTED.
- `agents/reporter/agent.py` — builds schema-validated `ReportFinding`s
  from CONFIRMED Verifier findings only, renders a Markdown report with an
  executive summary, per-finding technical detail, and remediation
  priority. (Previously mis-stated in README as "pending/scaffold" — it is
  complete.)
- `exec_server.py` — hardened FastAPI `/execute` daemon (shell-less argv
  execution, command whitelist, RoE re-check, bearer-token auth, output
  cap). Fully built and independently correct, but **not on the current
  execution path** — see [SCOPE] below.
- End-to-end run: `Dockerfile.sandbox` now installs the `graduation_project`
  package (editable, at `/opt/aegis`) alongside the offensive tools, so
  `docker compose run --rm sandbox python3 -m graduation_project.main`
  runs a real `recon -> exploit -> verify -> report` engagement against
  `dvwa` and writes `runs/engagement.sqlite3` + `reports/<run_id>.md` back
  to the host via bind mounts. This did not work before this branch (no
  container had both the tools and the package; see git history).
- `tests/` — `test_roe_enforcement.py`, `test_flag_verification.py`,
  `test_store.py`, `test_hydra_scan.py` (new) all pass:
  `python -m pytest -q` -> 12 passed, 2 subtests passed.

## [SCOPE] — deliberate decisions, not gaps

- **Exec API is not wired into the pipeline.** Every tool wrapper
  (`nmap_scan.py`, `sqlmap_scan.py`, `hydra_scan.py`, the exploit agent's
  `curl` calls) shells out via local `subprocess` because the orchestrator
  and the tools now run in the same `sandbox` container. Routing every
  call through `exec_server.py`'s HTTP API would add a network hop with no
  additional isolation benefit at this scope. `exec_server.py` is kept,
  working and tested standalone, for a future milestone where the
  orchestrator and the attack tools genuinely need to live on separate
  hosts.
- **Single target (DVWA), four agents.** The project's full-red-team
  ambition (per `SKILL.md`, section 1) is preserved as the eventual goal;
  this milestone is explicitly the historical "Whiteboxing Autonomous Red
  Teaming" web-only proof of concept, not a scope reduction of the final
  product.
- **Static plan, not LangGraph.** The orchestrator is deliberately NOT an
  LLM (see its own module docstring) so runs stay reproducible and
  benchmark-comparable (an XBOW-style evaluation needs this). This is a
  feature, not a missing LangGraph integration — see "Dynamic planning"
  below for what adding planning intelligence would actually require, which
  does not require adopting LangGraph.

## [OPEN] — genuinely unresolved, needs a decision or more work

- **Dynamic planning.** `Engagement.add_objective()` exists but nothing
  calls it after `default_plan()` builds the initial 5 objectives — the
  plan cannot currently grow or change based on what Recon/Exploit
  actually find. A `core/planner.py` that proposes new objectives (and gets
  logged/gated by the orchestrator the same way `_evaluate_flag`'s
  evaluator is) would close this without touching the deterministic
  executor's reproducibility guarantees.
- **Flag evaluation is a placeholder.** `main.py`'s
  `accept_any_nonempty_flag` accepts any non-empty candidate string; there
  is no real expected-flag comparison because the project doesn't yet
  define one for a non-CTF engagement.
- **`metasploit_scan.py` is unused.** Built (non-destructive `check`-only
  wrapper) but never called by `ExploitAgent` — README already correctly
  labels metasploit as "standalone." Leave as-is unless/until a module
  worth checking against DVWA is identified.
- **No multi-run comparison/benchmark harness yet.** `SKILL.md` section 7
  calls for manual-baseline / XBOW-style comparison; datasets, scoring, and
  repeat-count are not defined.
- **Reserve target `metasploitable2`** is deployed in `docker-compose.yml`
  but stays out of scope (`plan/roe.json`'s `out_of_scope`) until someone
  deliberately promotes it — this is intentional, not a bug, but worth
  being clear about if a grader asks why it's running at all.

## How to verify this status yourself

```bash
python -m pytest -q                                  # 12 passed, 2 subtests passed
docker compose up -d --build
docker compose cp sandbox_escape_test.sh sandbox:/tmp/sandbox_escape_test.sh
docker compose exec sandbox bash /tmp/sandbox_escape_test.sh  # PASS=7, FAIL=0
docker compose run --rm sandbox python3 -m graduation_project.main
cat reports/*.md                                      # the generated report
```
