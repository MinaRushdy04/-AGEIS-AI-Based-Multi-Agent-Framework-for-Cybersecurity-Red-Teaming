# Cross-Site Request Forgery (CSRF)
cwe: CWE-352
mitre:
severity: medium
summary: A state-changing request has no unpredictable token, so another site can make the victim's browser send it.

## Where it lives
State-changing actions done with a predictable request and only cookie auth:
password/email change, fund transfer, settings. On DVWA:
`/vulnerabilities/csrf/` (GET `password_new`,`password_conf`).

## How to test (non-destructive)
Inspect the state-changing form/request and check whether it carries an
unpredictable anti-CSRF token tied to the session, and whether `SameSite`
cookies are set. Prove it with a NO-OP: resend the request setting the value to
its current value (e.g. the same password), so nothing actually changes.

## How to confirm
The action succeeds from a forged/replayed request with no per-request token and
no SameSite protection — demonstrated without changing real state (the no-op).

## DVWA notes
Security level `low`. The password change takes a plain GET with no token; prove
it by setting the password to its existing value.

## Remediation
Require a per-request, per-session anti-CSRF token on every state-changing
request; set `SameSite=Lax/Strict` cookies; and re-authenticate for sensitive
changes.
