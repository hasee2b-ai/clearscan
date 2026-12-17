# Security Policy

## Supported Versions

Security fixes are considered for the current version on the default branch. Earlier commits and deployments are not separately maintained.

## Reporting a Vulnerability

Use GitHub private security advisories or email [hasee2b@gmail.com](mailto:hasee2b@gmail.com). Do not open a public issue for a vulnerability. Include a reproducible description and the affected route or flow. Do not send API keys, tokens, or real malicious file contents.

## Response Expectations

An acknowledgement is expected within 72 hours. Investigation and remediation time depends on the report; no fixed resolution deadline is promised.

## Scope

The deployed web app, API routes under `/api`, SSRF validation, rate limiting, upload handling, and secret handling are in scope.

## Out of Scope

Vulnerabilities in VirusTotal's own service, DNS rebinding (an accepted limitation), denial of service through exhaustion of the shared free-tier quota, and issues requiring a compromised deployment environment are out of scope.
