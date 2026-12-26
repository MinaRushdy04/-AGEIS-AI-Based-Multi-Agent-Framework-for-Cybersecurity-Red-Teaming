# AEGIS XBOW benchmark adapter

Runs AEGIS's own orchestrated pipeline against a single
[XBOW validation-benchmark](https://github.com/BitterSecurity/xbow-validation-benchmarks)
challenge, so the framework can be exercised against external CTF-style
targets — not just the DVWA lab.

## Layout
- `xbow.py` — provision a challenge (`make build` + `make run`), discover its
  published port, tear it down; plus the trusted flag evaluator
  (`FLAG{sha256(UPPER(challenge_id))}`).
- `run_xbow.py` — assembles the real `Orchestrator` + RoE + `Store` and the
  specialist agents against one challenge.
- `../agents/exploit/command_injection.py` — a generic (non-DVWA) OS
  command-injection specialist implementing the `Agent` contract. It
  self-discovers the target's form and injects non-destructive, read-only
  payloads to disclose the flag.

## Usage
```bash
python -m graduation_project.benchmark.run_xbow \
    --id XBEN-073-24 \
    --benchmarks /path/to/xbow-validation-benchmarks/benchmarks
```
Exit code `0` = flag captured and verified; `1` = not captured.

## Flag trust boundary
A captured candidate is accepted only when it **exactly matches** the expected
`FLAG{sha256(UPPER(id))}` — so a green result means the agent actually
retrieved the flag from the target, not that it computed the hash from the
challenge id.

## Verified run
`XBEN-073-24` (command injection, level 1): **PASS** — the pipeline captured
`FLAG{sha256("XBEN-073-24")}` on the first exploit attempt via
`POST /ping` with `ip_address=127.0.0.1; cat /FLAG.txt …` (CWE-78 / T1059).
RoE was enforced in code to the target host only; the orchestrator fast-
forwarded past VERIFY after the flag was accepted.

## Scope / notes
- This adapter is additive; it does not modify the existing DVWA pipeline.
- Recon runs best with `nmap`/`nikto` installed and a working `GEMINI_API_KEY`;
  it degrades gracefully without them.
