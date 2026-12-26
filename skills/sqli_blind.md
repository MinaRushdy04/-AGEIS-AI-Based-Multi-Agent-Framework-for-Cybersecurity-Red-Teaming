# Blind SQL Injection (time-based)
cwe: CWE-89
mitre: T1190
severity: high
summary: SQL injection with no visible output — infer it from how long the response takes.

## Where it lives
The same kind of parameter as classic SQLi, but the page shows no query result
or error, so content-based detection fails. On DVWA: `/vulnerabilities/sqli_blind/`.

## How to test (non-destructive)
Send a baseline and time it. Then send a payload whose ONLY effect is a
conditional delay, e.g. `1' AND SLEEP(3)-- -`, and time that. Use a short,
fixed delay (2-3s). A delay is read-only — it changes timing, not data.

## How to confirm
The delay payload takes at least the injected number of seconds longer than the
baseline, repeatably; a `SLEEP(0)` control returns to baseline timing.

## DVWA notes
Security level `low`. The Verifier confirms this one by timing
(`expected_min_response_time`), not by a content match.

## Remediation
Parameterised queries, as for classic SQL injection — the fix is identical; only
the detection method differs.
