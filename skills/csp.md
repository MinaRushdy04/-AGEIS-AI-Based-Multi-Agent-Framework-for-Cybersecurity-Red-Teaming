# Weak Content-Security-Policy
cwe: CWE-693
mitre:
severity: medium
summary: The CSP is missing or permissive, so it does not actually block injected scripts.

## Where it lives
The `Content-Security-Policy` response header on HTML pages. On DVWA:
`/vulnerabilities/csp/`.

## How to test (non-destructive)
Fetch the page and read the CSP header. Check for `unsafe-inline`,
`unsafe-eval`, wildcard `*` sources, or allow-listed hosts that serve arbitrary
JS (e.g. public CDNs with open endpoints). Header inspection only.

## How to confirm
The policy permits inline or externally-hosted script that an XSS could use —
i.e. the CSP would not stop a script-injection attack.

## DVWA notes
Security level `low`. The page offers CSP presets that allow-list script
sources an attacker can abuse; the proof is the CSP header value.

## Remediation
Ship a strict policy: no `unsafe-inline`/`unsafe-eval`, explicit trusted
sources only, use nonces or hashes for inline scripts, and set
`default-src 'self'`.
