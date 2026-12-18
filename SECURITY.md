# Security Policy

## Reporting Security Issues
Please report security vulnerabilities via GitHub Security Advisories.

## Threat Model
See [docs/APPROVALS.md](docs/APPROVALS.md) §4. In short:
- Authentication of reviewers by OIDC (authorization code + PKCE), MFA and a fresh `auth_time` for approving and revoking, roles from IdP groups
- Separation of duties (approver ≠ requester/author/publisher) and a two-person rule in production
- Approvals as DSSE `application/vnd.skgate.approval.v1+json`, signed per approver by keys held in OpenBao Transit, verified by skgate
- CSRF and XSS protection on the review UI; no state change via GET
- Hash-chained, append-only audit log
