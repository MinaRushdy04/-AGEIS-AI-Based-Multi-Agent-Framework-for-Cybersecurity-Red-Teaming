# File Inclusion / Path Traversal (LFI/RFI)
cwe: CWE-98
mitre: T1190
severity: high
summary: A file/page parameter is used to build a filesystem path, so an attacker can read other files.

## Where it lives
Parameters that name a page, template, language file or document:
`?page=`, `?file=`, `?lang=`. On DVWA: `/vulnerabilities/fi/` (GET `page`).

## How to test (non-destructive)
Request the legitimate value first. Then request a known-safe system file via
traversal, e.g. `page=../../../../etc/passwd` or `page=/etc/hostname` — reading
a file is non-destructive. Do not fetch remote URLs you do not control.

## How to confirm
The response contains the contents of a file outside the web root (e.g.
`/etc/passwd` lines `root:x:0:0:`) that the legitimate value never returns.

## DVWA notes
Security level `low`. `page=/etc/passwd` is included directly.

## Remediation
Never build a filesystem path from request input. Use a fixed allow-list of
permitted page names, and disable inclusion of remote/user-controlled paths at
the runtime level.
