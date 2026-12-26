# Weak Authentication / Brute-Forceable Login
cwe: CWE-307
mitre: T1110.001
severity: medium
summary: The login accepts unlimited guesses with no lockout or rate limit.

## Where it lives
Login forms, API token endpoints, any credential check. On DVWA:
`/vulnerabilities/brute/` (GET `username`,`password`).

## How to test (non-destructive)
Submit a few wrong credentials and confirm the app neither slows down, locks
out, nor shows a CAPTCHA. Then try a tiny list of common/default pairs (e.g.
admin/password). Keep the list small — this is a control check, not a mass
crack.

## How to confirm
A known weak pair logs in (response differs from the failure page: "Welcome"
vs "Username and/or password incorrect"), and repeated failures were never
throttled or locked.

## DVWA notes
Security level `low`, no anti-automation. hydra can drive the form; admin/password
succeeds.

## Remediation
Add account lockout or exponential rate-limiting after a few failures, plus a
CAPTCHA on repeated failures. Enforce password strength and offer MFA.
