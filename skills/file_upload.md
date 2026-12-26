# Unrestricted File Upload
cwe: CWE-434
mitre: T1190
severity: critical
summary: The app accepts a file it should reject (e.g. a script), which can then be executed on the server.

## Where it lives
Upload features: avatars, documents, images. On DVWA:
`/vulnerabilities/upload/`.

## How to test (non-destructive)
Upload a tiny, harmless proof file with an executable extension (e.g. a `.php`
that only prints a fixed marker), then request it from the path the app
returns. The payload does nothing but echo a marker — no shell, no writes
elsewhere.

## How to confirm
Requesting the uploaded file executes it (the marker is returned as server
output, not as source text), proving the server ran attacker-supplied code.

## DVWA notes
Security level `low`. Uploads land in `/hackable/uploads/`; a `.php` proof file
there executes.

## Remediation
Validate file type by content, not extension; store uploads outside the web
root or on a domain that never executes code; generate server-side filenames;
and deny execution in the upload directory.
