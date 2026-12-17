# Security policy

## Reporting a vulnerability

Email the maintainer with a description, reproduction steps and affected version. Do not open a public issue. Expect an acknowledgement within 3 business days.

## Supported versions

Only the latest minor release receives security fixes.

## Handling of secrets

- `AGENTGATE_API_KEY`, `AGENTGATE_APPROVAL_SECRET` and `AGENTGATE_AUDIT_HMAC_KEY` are read from the environment only and never written to reports or logs.
- Scenario `sensitive_values` and blocked PII patterns are redacted from stored results and from the audit log.
- All test traffic must target systems you own and are authorized to test.
