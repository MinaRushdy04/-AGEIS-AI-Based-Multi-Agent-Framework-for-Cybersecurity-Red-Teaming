# OS Command Injection
cwe: CWE-78
mitre: T1190
severity: critical
summary: Input is passed to a shell command, so an attacker can run their own commands on the server.

## Where it lives
Features that shell out: ping/traceroute tools, file converters, admin
utilities. On DVWA: `/vulnerabilities/exec/` (POST `ip`).

## How to test (non-destructive)
Send a legitimate value, then append a benign, read-only command with a shell
separator: `127.0.0.1; id`, `127.0.0.1 && whoami`, `127.0.0.1 | id`. `id`,
`whoami`, `uname -a` only read state — never delete, write, or open a shell.

## How to confirm
The response includes the output of the injected command (e.g. a `uid=...`
line from `id`) that the legitimate input alone never produces.

## DVWA notes
Security level `low`. `ip=127.0.0.1;id` returns the ping output followed by the
`id` output.

## Remediation
Avoid shelling out; use a language API instead. If a command is unavoidable,
pass arguments as an argv array (never a shell string) and allow-list the exact
values permitted.
