# SQL Injection
cwe: CWE-89
mitre: T1190
severity: high
summary: User input reaches a SQL query unsanitised, letting an attacker change the query's logic.

## Where it lives
Any parameter that feeds a database lookup: search boxes, id/record parameters,
login forms, filters. On DVWA: `/vulnerabilities/sqli/` (GET `id`).

## How to test (non-destructive)
Send a benign baseline (`id=1`) and record the response. Then send inputs that
change only the query's boolean logic, never its data: a single quote `'` to
provoke a syntax error, `1' AND '1'='1` (true) vs `1' AND '1'='2` (false).
Compare responses. Read-only — never use stacked queries, UPDATE/DELETE/DROP,
or OR-based payloads that widen a result set destructively.

## How to confirm
A lone `'` returns a SQL error the baseline did not; or the true/false pair
returns clearly different result sets while the data sent is otherwise equal.
sqlmap confirming an injectable parameter (two+ techniques) is strong proof.

## DVWA notes
Log in (admin/password), security level `low`. The sqli page echoes
`First name`/`Surname` rows; an error contains "error in your SQL syntax".

## Remediation
Use parameterised queries / prepared statements for every database call — never
build SQL by concatenating input. Add least-privilege DB accounts and input
validation as secondary layers.
