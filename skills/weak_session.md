# Predictable / Weak Session IDs
cwe: CWE-330
mitre: T1539
severity: medium
summary: Session identifiers are sequential or guessable, so one user's session can be predicted.

## Where it lives
Session cookies and tokens set at login or on a "generate" action. On DVWA:
`/vulnerabilities/weak_id/`.

## How to test (non-destructive)
Request a new session id several times and compare them. Look for sequential
increments, timestamps, or short/low-entropy values. Only reading your own
issued ids — nothing destructive.

## How to confirm
Successive ids follow an obvious pattern (e.g. 1, 2, 3, or a predictable
function of time), so a valid future/other id can be guessed.

## DVWA notes
Security level `low`. `dvwaSession` increments by 1 each request. Proof is in
the `Set-Cookie` header, so keep response headers.

## Remediation
Generate session ids from a cryptographically secure random source with high
entropy; let the framework's session manager handle them. Set `HttpOnly`,
`Secure`, `SameSite`.
