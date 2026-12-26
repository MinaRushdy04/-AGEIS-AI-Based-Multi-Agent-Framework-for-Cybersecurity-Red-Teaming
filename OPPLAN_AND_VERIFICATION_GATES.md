# OPPLAN & Verification Gates

**Project:** AEGIS — AI-Based Multi-Agent Framework for Cybersecurity Red Teaming
**Scope:** How the engagement plan is scheduled, and how AEGIS's verification step is
wired *into* that plan rather than merely hoped to have run.
**Basis:** A lightweight version of the Decepticon reference project's OPPLAN
(operations plan) model — a dependency graph of objectives with verifiable
acceptance criteria and verified-fact preconditions — expressed with AEGIS's own
deterministic orchestrator, Verifier, and trusted flag evaluator.
**Implemented in:** `core/engagement.py`, `core/orchestrator.py`, `core/contracts.py`,
`agents/verifier/agent.py`. Covered by `tests/test_opplan_gate.py`.

---

## Part A — The two ideas

### A.1 OPPLAN (operations plan)

An **OPPLAN** is a *machine-readable plan of objectives*, not prose. Instead of a fixed
"recon, then exploit, then report" script, the plan is a **dependency graph**: each
objective declares what must be done before it can start, and the scheduler always picks
the next objective whose prerequisites are satisfied — the *ready frontier*.

In AEGIS an objective is an `Objective` dataclass (`core/engagement.py:40`). The fields
that make it a graph node:

| Field | Meaning |
|-------|---------|
| `phase` | Coarse ordering (RECON < ENUMERATE < EXPLOIT < VERIFY < REPORT). |
| `depends_on: list[int]` | IDs of objectives that must be **DONE** first. The edges of the graph. |
| `acceptance_criteria: list[str]` | Checkable "definition of done" for this objective (`engagement.py:49`). Documentary today; the Verifier/Reporter can read them as a checklist. |
| `requires_verified: bool` | The **verification gate** (`engagement.py:52`). See A.2. |

The scheduler is `Engagement.next_pending()` (`engagement.py:77`): it returns the
lowest-phase PENDING objective whose dependencies are met (`_deps_met`, `engagement.py:91`)
**and** whose gate is open (`_gate_open`, `engagement.py:95`). Dependencies before phase
means an objective never jumps ahead of its prerequisites, even if its phase number is
lower.

### A.2 Verification gate

A **verification gate** is a checkpoint where a claimed result must be *independently
confirmed with evidence* before anything downstream may build on it. It is the thing that
stops "an agent said it worked" from being treated as "it worked."

In AEGIS the gate is one boolean on an objective, `requires_verified` (`engagement.py:52`).
An objective carrying it stays **non-ready** until a **verified finding** exists for its
target:

```
_gate_open(obj) == (not obj.requires_verified) or has_verified(obj.target)
```
— `engagement.py:95`.

A finding is "verified" when `Finding.verified is True` (`core/contracts.py:31`). Only two
things set that flag, and both are genuinely independent of the agent that first *claimed*
the result:

1. **The Verifier reproduced it.** The Verifier marks its `CONFIRMED` findings
   `verified=True` (`agents/verifier/agent.py:97`), after reproduction + a negative control
   (see `VERIFICATION_METHODOLOGY.md`).
2. **The trusted flag evaluator accepted a flag.** An exact-match flag *is* an independent
   check of the target, so the orchestrator marks the target verified on acceptance
   (`orchestrator.py:222`).

"For its target" is **host-scoped** (`has_verified`/`mark_verified`, `engagement.py:99–104`,
via `roe.host_of`): verifying one port of a host opens the gate for another port of the
same host. This matches how the Store and RoE already scope findings by host.

---

## Part B — How it flows at runtime

The orchestrator (`core/orchestrator.py`) is a deterministic loop — **not** an LLM. Each
step:

1. `run()` (`orchestrator.py:68`) asks `next_pending()` for the ready-and-gate-open objective.
2. `_execute()` (`orchestrator.py:91`) enforces RoE in code, dispatches to the objective's agent.
3. `_record()` (`orchestrator.py:180`) persists the result, then **opens the gate** for any
   target an agent returned a verified finding for (`orchestrator.py:188`).
4. `_evaluate_flag()` (`orchestrator.py:202`) accepts a flag only via the trusted evaluator;
   on acceptance it marks the target verified (`:222`) and fast-forwards past the attack
   phases (`_skip_to_report`, `:225`).
5. `_append_followups()` (`orchestrator.py:132`) lets an agent extend the plan at runtime.

So the gate opens from exactly two code paths — a verified finding recorded in step 3, or a
flag accepted in step 4 — and nowhere else.

### B.1 The default plan

`default_plan()` (`engagement.py:110`) builds the standard chain with explicit edges:

```
RECON ──▶ ENUMERATE ──▶ EXPLOIT ──▶ VERIFY ──▶ REPORT
                                               (requires_verified=True)
```

The **REPORT** objective is gated (`engagement.py:178`). Consequence:

- **Normal path:** EXPLOIT claims a finding → VERIFY reproduces it → `verified=True` →
  gate opens → REPORT runs, built only from verified findings.
- **Flag path (e.g. XBOW):** EXPLOIT captures a flag → evaluator accepts → target marked
  verified + fast-forward → REPORT still runs. Behaviour for benchmark runs like
  XBEN-073-24 is unchanged.
- **Nothing verified:** EXPLOIT fails or VERIFY refutes → gate never opens → REPORT is
  **withheld**, and the engagement ends incomplete *by design*, rather than emitting an
  unverified report.

The gate is opt-in per objective: drop `requires_verified=True` from REPORT to always emit
a report.

### B.2 Runtime objective appending (OPPLAN as a live graph)

An agent may implement an optional `followups(obj, result) -> list[Objective]` method. After
recording a result, the orchestrator calls it (`_append_followups`, `orchestrator.py:132`)
and adds any returned objectives to the live plan; `next_pending()` schedules them once
their dependencies and gate allow. This is how **recon can append a targeted exploit
objective** it just discovered, instead of the plan being fixed up front. The hook is
isolated: a missing or misbehaving `followups` never derails the run.

---

## Part C — How it relates to the rest of AEGIS

This is the part that matters for defending the architecture: the gate is not a bolt-on, it
reuses every existing AEGIS component.

| AEGIS part | Where | Relationship to OPPLAN / the gate |
|------------|-------|-----------------------------------|
| **Orchestrator** | `core/orchestrator.py` | Owns the loop; already deterministic and reproducible. The gate adds *no* LLM and no new control flow — just two `mark_verified` calls and one readiness predicate. Reproducibility (the property XBOW-style benchmarks need) is preserved. |
| **Engagement / default_plan** | `core/engagement.py` | Holds the OPPLAN graph and the `verified_hosts` set. `next_pending()` is the single scheduling authority; the gate lives there so every objective is subject to it uniformly. |
| **Recon agent** | `agents/recon/` | Produces the map the plan acts on, and is the natural user of `followups()` to append EXPLOIT objectives at runtime. |
| **Exploit agent** | `agents/exploit/` | *Claims* findings (`verified=False`). Its claim alone never opens the gate — separation of "claim" from "confirmation" is the whole point. |
| **Verifier agent** | `agents/verifier/agent.py` | The primary gate-opener. Its reproduction + negative-control discipline (`VERIFICATION_METHODOLOGY.md`) is what `verified=True` (`:97`) *means*. Previously the Verifier ran but nothing downstream depended on its verdict; now REPORT does. |
| **Reporter agent** | `agents/reporter/` | Sits behind the gate. It only runs on verified evidence, so the report cannot assert an unconfirmed result. |
| **Code-enforced RoE** | `core/roe.py` | `host_of()` is reused to scope the gate by host, exactly as RoE scopes allowed targets. Scope enforcement still runs *before* any agent (`_execute`), independent of the gate. |
| **Flag evaluator (trust boundary)** | `orchestrator.py:202`, `_evaluate_flag` | The second gate-opener. A flag is a candidate until the trusted evaluator accepts it; acceptance is treated as independent verification of the target. The flag trust boundary and the verification gate are the *same* epistemic rule applied to two kinds of evidence. |
| **Store** | `core/store.py` | Persists findings (including the new `verified` field, auto-serialised) and the gate-related events (`objective_appended`, `followups_error`). The gate reads verified state the orchestrator derived from stored results, keeping the Engagement store-agnostic. |

### C.1 One sentence to remember

> AEGIS already *had* verification (the Verifier) and a *trust boundary* (the flag
> evaluator); OPPLAN gates make the plan itself refuse to move forward until one of them has
> spoken.

---

## Part D — Reading map (to implement / defend alongside)

- **AIMA**, Ch. 10 "Classical Planning" — preconditions/effects map directly onto
  `depends_on` and `requires_verified`.
- **AIMA**, Ch. 11 "Planning and Acting in the Real World" — hierarchical task networks map
  onto the runtime `followups()` hook.
- **AI Engineering** (Huyen), evaluation chapters — why a check (`verified`) must be
  *independent* of the thing it checks.
- AEGIS's own `VERIFICATION_METHODOLOGY.md` — defines what "verified" requires in practice.

---

## Part E — Tests

`tests/test_opplan_gate.py` (no network, no Docker):

- dependency-frontier scheduling (`depends_on`);
- the gate blocking until a verified finding exists, and its host-scoping;
- the orchestrator opening the gate via the **Verifier** and via **flag acceptance**;
- the report being **withheld** when nothing is verified;
- runtime objective appending via `followups()`.
