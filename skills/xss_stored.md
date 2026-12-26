# Stored (Persistent) Cross-Site Scripting
cwe: CWE-79
mitre: T1059.007
severity: high
summary: Injected script is saved by the app and runs for every user who later views it.

## Where it lives
Anything saved and re-displayed: comments, guestbooks, profiles, messages. On
DVWA: `/vulnerabilities/xss_s/` (POST `txtName`,`mtxMessage`).

## How to test (non-destructive)
Submit an entry containing a unique, inert marker payload (e.g.
`<svg onload=1>MARKER</svg>`), then re-open the page and check whether it is
rendered as live HTML. Clean up test entries where possible.

## How to confirm
On reload, the stored payload appears un-encoded in the page for any viewer —
persistence plus un-escaped output together prove stored XSS.

## DVWA notes
Security level `low`. The guestbook stores and re-renders `mtxMessage` verbatim.

## Remediation
Encode on output (not only on input), context-aware. Validate/allow-list stored
content and add a strict CSP. Encoding at render time is the primary fix.
