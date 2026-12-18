# Changelog

## 0.2.0 — DSSE approvals for skgate (WP11)

Breaking rewrite of the prototype (E07-R009, E07-R031, E06-R029 source side).

### Added
- Approvals as DSSE `application/vnd.skgate.approval.v1+json` with skgate's exact `ApprovalPayload`. Each payload is validated against the
  vendored skillspec schema (commit `6193318a`, sha256 pinned in `pkg/approval/schema/PIN`), signed per approver, and self-verified with a port
  of skgate's `verifyApproval` before release.
- Cross-repository test `test/skgatecompat`: skgate's own `verifyApproval`, `ApprovalDigest` and `SignApproval` (skgate `7d865885`) run on
  approvals produced by skdesk. Also a committed golden vector (`pkg/approval/testdata/golden-approval-v1.dsse.json`).
- Generic OIDC login (authorization code + PKCE S256, nonce, browser-bound state, strict ID-token checks) and roles from IdP groups.
- MFA (`acr`/`amr`) and a fresh `auth_time` are required to approve and to revoke. A stale login steps up with `max_age=0&prompt=login`.
- Separation of duties (approver ≠ requester, skgate requester, author or publisher) and a two-person rule (distinct approvers; on and
  mandatory in production mode).
- Approver keys in OpenBao/Vault Transit (skgate `TransitKeySigner` contract), and the approver key set for skgate at `GET /api/v1/keyset` and
  `skdesk keyset`.
- SQLite store (restart-safe) for review items, decisions, approvals and sessions. An append-only, hash-chained audit log, verified at start-up,
  by `skdesk audit-verify` and at `/audit`.
- Approval revocation at skgate (`approval:<digest>`) by an approver or admin with a fresh MFA login.
- Review UI with approve, reject and revoke forms (POST + CSRF token, Origin/Sec-Fetch-Site checks, CSP, escaped templates). JSON API for intake
  and retrieval.
- Production-mode validation: Transit only (file keys refused), https only, two-person rule, MFA rule, scoped keys, skgate configured.

### Removed
- The raw Ed25519-over-`sha256(payload)` signing (`signer.SignPayload`, `signer.VerifySignature`). No verifier accepts it.
- The in-memory ticket manager and the seeded demo ticket.
- `skdesk keygen` printing a private key to stdout. It now writes a `0600` file and refuses to overwrite one.
- The "Production-Ready" badge.

### Changed tests
- `pkg/signer` `TestSigner`: the same round trip and tamper check, now over DSSE PAE instead of the removed raw scheme, plus a payloadType check.
- `pkg/ticket` `TestTicketLifecycle`: the same lifecycle (PENDING → APPROVED with a signature). The prototype API it called took a free-text
  reviewer and a raw private key, and used the non-digest `sha256:abcd`. It now uses an authenticated approver with MFA and their own key,
  another person as requester, and a valid digest.
