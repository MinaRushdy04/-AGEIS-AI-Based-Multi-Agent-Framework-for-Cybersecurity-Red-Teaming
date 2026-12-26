# Reflected Cross-Site Scripting (XSS)
cwe: CWE-79
mitre: T1059.007
severity: medium
summary: Input is reflected into the page unencoded, so an attacker's script runs in the victim's browser.

## Where it lives
Anything echoed back into a response: search terms, names, error messages,
query parameters. On DVWA: `/vulnerabilities/xss_r/` (GET `name`).

## How to test (non-destructive)
Send a unique harmless marker and check whether it is reflected without
encoding. Use an inert proof payload such as `<svg onload=1>` or
`<b>MARKER123</b>` — observe whether tags land un-escaped. No cookie theft or
external callouts needed to prove it.

## How to confirm
The payload appears in the response body as live HTML (e.g. literal `<script>`
or `<svg ...>` rather than `&lt;script&gt;`), so it would execute in a browser.

## DVWA notes
Security level `low`. `name=<script>alert(1)</script>` is reflected verbatim.

## Remediation
Context-aware output encoding for every untrusted value (HTML-escape in HTML,
attribute-escape in attributes). Add a Content-Security-Policy as defence in
depth.
