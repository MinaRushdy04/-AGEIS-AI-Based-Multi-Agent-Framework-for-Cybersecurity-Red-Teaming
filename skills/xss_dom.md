# DOM-based Cross-Site Scripting
cwe: CWE-79
mitre: T1059.007
severity: medium
summary: Client-side JavaScript writes attacker-controlled input into the DOM, so the server never sees the payload.

## Where it lives
Pages whose JS reads `location`, `document.URL`, `location.hash` or a query
param and writes it into the page via `innerHTML`/`document.write`. On DVWA:
`/vulnerabilities/xss_d/` (GET `default`).

## How to test (non-destructive)
Read the page's JavaScript to find the source→sink flow. Put an inert marker in
the parameter/fragment the sink reads and observe (in a browser or by reading
the sink) whether it lands as HTML. The payload is a harmless marker.

## How to confirm
Input from a client-side source reaches a dangerous sink without encoding, so it
would execute in the browser — even though the server response is unchanged.

## DVWA notes
Security level `low`. The `default` parameter is written into the page by
client-side JS.

## Remediation
Use safe DOM APIs (`textContent`, not `innerHTML`); encode for the sink's
context; avoid `document.write`/`eval` on untrusted input; add a strict CSP.
