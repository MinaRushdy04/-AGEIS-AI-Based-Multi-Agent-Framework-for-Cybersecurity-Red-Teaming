# AEGIS — AI-Based Multi-Agent Framework for Cybersecurity Red Teaming

**CEAI · SUE · Class of '27 Graduation Project** — prepared by a 3‑person squad.
**Supervisors:** Dr. Hesham Hamed Amin · EmadelDin Abbas Mazied
**Reference project:** [Decepticon](https://github.com/PurpleAILAB/Decepticon)

AEGIS is an AI‑driven, multi‑agent framework that performs **web‑application
red‑teaming** inside a closed, isolated Docker lab. A deterministic orchestrator
drives a pipeline of specialized agents (recon → exploit → verify → report)
against an authorized vulnerable target (DVWA), under machine‑enforced Rules of
Engagement.

> **Scope:** This project is deliberately limited to the **web‑application
> layer**, tested in a **self‑owned, air‑gapped lab**. No production or
> third‑party systems are involved.

---

## Architecture

| Component | Role |
|-----------|------|
| **Orchestrator** (`core/orchestrator.py`) | Deterministic scheduler (NOT an LLM). Picks the next pending objective by phase, builds a fresh `Task` with the RoE and only the relevant prior findings, **enforces scope in code**, dispatches to the agent, and records the outcome. |
| **Engagement** (`core/engagement.py`) | Phases: `RECON(1) → ENUMERATE(2) → EXPLOIT(3) → VERIFY(4) → REPORT(5)`. |
| **Contracts** (`core/contracts.py`) | `Finding`, `Task`, `AgentResult`, and the `Agent` protocol. Agents never write state; the orchestrator records results. |
| **RoE** (`core/roe.py` + `plan/roe.json`) | Scope allowlist and its enforcement — a code‑level guard rail that complements network isolation. |
| **Store** (`core/store.py`) | Persistent run log / results (SQLite). |
| **Exec API** (`exec_server.py`) | Decepticon‑compatible `/execute` daemon that runs tool commands inside the sandbox, behind a command whitelist **and** RoE enforcement. |

---

## The Lab (Docker)

`docker-compose.yml` brings up the isolated environment:

| Service | Role | Scope |
|---------|------|-------|
| **sandbox** | Kali attacker container (runs the tools + Exec API) | attacker |
| **dvwa** | Damn Vulnerable Web Application — the target | **in scope** |
| **app** | The AEGIS agents (started on demand) | attacker |
| **metasploitable2** | Reserve target | **out of scope** (not authorized) |
| **bridge / infra** | Network / management‑plane placeholders | out of scope |

**Networks:** `sandbox-net` (internal, **air‑gapped — no internet**),
`management-net`, and a `web-expose` bridge so DVWA is reachable at
`http://localhost:8080/` for inspection. Isolation is verified by
`sandbox_escape_test.sh` (see below).

---

## Agents & Phases

| # | Agent | Phase | Status |
|---|-------|-------|--------|
| 1 | **Recon** | RECON / ENUMERATE | ✅ built — nmap, nikto, gobuster, header_check |
| 2 | **Exploit** | EXPLOIT | ✅ built — 12 DVWA checks; optional LLM-driven mode for any target |
| 3 | **Verifier** | VERIFY | ✅ built — independent reproduction + negative control |
| 4 | **Reporter** | REPORT | ✅ built — Markdown report from CONFIRMED findings only |

---

## Security Tooling

Each tool is wrapped so its raw output is parsed into a structured `Finding`
(see `TOOL_OUTPUT_INTERPRETATION.md`) and mapped to MITRE ATT&CK
(`core/attack_map.py`, see `MITRE_ATTACK_MAPPING.md`).

**Reconnaissance:** `nmap` (T1595.001), `nikto` / `header_check` (T1595.002),
`gobuster` (T1595.003).

**Exploitation** — the Exploit agent uses the tool first and falls back to a
built‑in non‑destructive `curl` probe:

| Tool | Detects | CWE | ATT&CK |
|------|---------|-----|--------|
| **sqlmap** | SQL injection (type + DBMS) | CWE‑89 | T1190 |
| **hydra** | Weak login credentials (web form brute force) | CWE‑307 | T1110.001 |
| **metasploit** | Exploitability `check` (non‑destructive), standalone | — | T1190 |

All exploitation is **detection‑only and non‑destructive** — no `DROP`/`DELETE`/
`UPDATE`, no data dumping, no DoS. Every payload + response is recorded as
evidence.

---

## Rules of Engagement (machine‑enforced)

Scope and boundaries live in **`plan/roe.json`** (human‑readable summary in
`RULES_OF_ENGAGEMENT.md`). The `machine_enforcement` block is read and applied
at two layers:

1. **Orchestrator guard rail** (`RulesOfEngagement.from_roe_file`) — every target
   is checked against the in‑scope allowlist before any agent acts.
2. **Exec API chokepoint** (`exec_server.py`) — every command is checked before
   it runs: out‑of‑scope hosts, destructive command patterns (`rm -rf /`,
   `mkfs`, `dd of=/dev/…`), and forbidden destinations (e.g. cloud‑metadata IPs)
   are rejected with HTTP 403.

Only **DVWA** is in scope; everything else is denied.

---

## Verification Methodology

Findings are confirmed, not assumed (`VERIFICATION_METHODOLOGY.md`):

- **Reproduction** — the Verifier re‑sends the recorded payload using the same
  sender the Exploit agent used (no duplicated attack code).
- **Negative control** — benign input is shown *not* to trigger the vulnerability.
- **Confidence** — `verified` (two independent methods) vs `probable` (single
  method); CVSS‑aligned severity bands (`core/report_schema.py`).

---

## Documentation Index

| Document | Covers |
|----------|--------|
| `RULES_OF_ENGAGEMENT.md` + `plan/roe.json` | Scope, boundaries, machine enforcement |
| `TOOL_OUTPUT_INTERPRETATION.md` | How each tool's output becomes a structured `Finding` |
| `MITRE_ATTACK_MAPPING.md` | Tool → ATT&CK tactic/technique mapping |
| `SANDBOX_ESCAPE_TESTS.md` + `sandbox_escape_test.sh` | Container‑isolation tests (with positive control) |
| `VERIFICATION_METHODOLOGY.md` | Reproduction, negative control, confidence, severity |

---

## Running the Lab

```bash
# 1) Build and start the isolated environment
docker compose up -d --build

# 1b) Run one full engagement; the report is saved in reports/
docker compose run --rm --build app

# 2) Confirm the sandbox is isolated (expect PASS=7, FAIL=0)
docker compose cp sandbox_escape_test.sh sandbox:/tmp/sandbox_escape_test.sh
docker compose exec sandbox bash /tmp/sandbox_escape_test.sh

# 3) Run the test suite (no API key or lab needed)
uv run pytest -q
```

The `app` container prepares DVWA's database if needed, then runs the agents.
Every tool command goes to the sandbox's Exec API (`core/sandbox.py`), where the
whitelist and `plan/roe.json` are enforced. The app container has internet access
for the LLM API; the sandbox stays air-gapped. To require a password on the Exec
API, set `SANDBOX_TOKEN` in `.env`.

**LLM settings:** copy `env.example` to `.env` and set `GEMINI_API_KEY`. The same
file sets the model, the fallback model, and the call and token limits for one
engagement. All agents share one client (`llm/client.py`). Without a key, or if
every model fails, agents log a warning and continue with their deterministic
tools. **Providers.** The shared client talks to three providers through `llm/providers.py`,
chosen per model id: a `claude...` id goes to **Anthropic** (Claude Messages API,
`ANTHROPIC_API_KEY`); a `vendor/model` id (contains `/`, e.g.
`meta-llama/llama-3.1-70b-instruct`) goes to **OpenRouter**, an OpenAI-compatible
gateway (`OPENROUTER_API_KEY`, `OPENROUTER_BASE_URL`); anything else
(`gemini-3.6-flash`) goes to **Gemini**. This lets the exploit role use a model
from another vendor — one that performs authorized security-testing execution —
while recon/planner stay on Gemini, with no change to any agent: only the model
list changes. A model whose provider has no key is skipped at call time, so the
fallback simply moves on. Adding another OpenAI-compatible gateway or API later
is a change in `llm/providers.py` alone.

**Per-role models.** Each agent role can use its own ordered model list via
`AEGIS_<ROLE>_MODELS` (e.g. `AEGIS_EXPLOIT_MODELS`), resolved by
`llm/factory.py` (`LLMFactory`); unset roles use the shared default. The first
model that gives a usable answer wins and the rest are fallbacks. For the
exploit loop, `run_loop_fallback` additionally moves to the next model when one
*declines* the task (finishes immediately without acting) — detected by the
shape of the run, not by matching words — so the exploit role can point at a
model that performs authorized security-testing execution, with fallbacks, and
with no attempt to defeat any model's safety policy. If no configured model
acts, the run falls back to the deterministic agent. The exploit role also
loads an authorized-lab system prompt (`llm/prompts/exploit.md`).

Set `AEGIS_EXPLOIT_AGENT=llm` to use the LLM-driven exploit agent
(`agents/exploit/llm_agent.py`): instead of the fixed DVWA checks, the model is
given a toolset (`http_get`, `http_post`, `list_forms`, `sqlmap`) and drives
its own explore-and-test loop, so it also works on targets other than DVWA. It
needs a key; without one the run falls back to the deterministic agent. Tool
output is framed as untrusted, and every tool still goes through the sandbox,
so `plan/roe.json` bounds it.

Each vulnerability class has a short playbook under `skills/` (`skills.py` loads
them). The LLM exploit agent loads **only** the one skill for the class a
focused objective targets — how to test it non-destructively, how to confirm
it, DVWA notes, CWE and remediation — so the model gets relevant guidance
without a huge prompt. The planner is shown just the one-line summaries, and
the Reporter reuses a skill's header. Adding a class is a new `skills/*.md`
plus its entry in `ATTACK_CATEGORIES`.

With a key, the **Reporter** has the LLM write the executive summary and the
**Verifier** add a one-line plain-language note to each confirmed finding
(rendered as "Why it matters"). Both degrade to the deterministic report if the
LLM is unavailable. The verdict itself is never the LLM's: a finding is
CONFIRMED only by the Verifier's own reproduction, and every finding's name,
CWE and remediation come from the hand-written entries or the skills library —
so confirmed command injection, CSRF, stored XSS, file upload, weak session,
CSP and DOM-XSS now get a real writeup instead of a generic one.

Set `AEGIS_PLANNER=llm` to turn on the dynamic planner (`llm/planner.py`):
after recon, the LLM turns the findings into a prioritised shortlist of focused
exploit objectives, which the Recon agent appends to the live plan through the
orchestrator's `followups` hook. The model only names *what* to test (a
vulnerability class from a fixed list, a path, a parameter) and *in what order*;
the code forces the target to the in-scope one, drops unknown classes, and caps
the count (`AEGIS_PLANNER_MAX`). Off by default, so the static plan is unchanged;
no key, or an LLM refusal, simply yields no extra objectives.

Each LLM call is saved with its prompt and reply in the run log:

```bash
python -c "import sqlite3; [print(r[0]) for r in sqlite3.connect('runs/engagement.sqlite3').execute('select payload from events where kind=?', ['llm_call'])]"
```

DVWA is reachable for inspection at `http://localhost:8080/`
(default credentials `admin` / `password`, security level `low`).

---

## Tech Stack

- **Language:** Python ≥ 3.12 (package `graduation_project` under `src/`)
- **Orchestration:** deterministic scheduler + agent protocol (Decepticon‑compatible contracts)
- **Exec API:** FastAPI (`/execute`, `/healthz`)
- **Lab:** Docker Compose — Kali sandbox, DVWA target, isolated networks
- **Tooling:** nmap, nikto, gobuster, sqlmap, hydra, metasploit
- **Target:** DVWA (Damn Vulnerable Web Application)

---

## Project Status

**Done:** isolated lab + tooling, Recon / Exploit / Verifier agents, exploit tool
wrappers, machine‑enforced RoE, and the full security‑methodology documentation.

The full `recon → exploit → verify → report` pipeline runs from Compose, with a
shared LLM layer (planner, LLM-driven exploit option, LLM report summary and
verifier notes) and the attack-skills library on top.

### Evaluation

`python -m graduation_project.benchmark.evaluate` runs the pipeline over a set
of scenarios and writes a comparison report (`reports/evaluation.md`). The DVWA
preset compares the deterministic exploit path, the same with the dynamic
planner on, and the LLM-driven path side by side (confirmed findings, flag,
steps, time, LLM usage). Add XBOW challenges with
`--benchmarks <dir> --xbow-id XBEN-073-24` (repeatable); building a challenge
needs Docker plus reachable OS-package mirrors for its base image.

**Next:** DVWA at higher security levels, and a larger benchmark subset.
