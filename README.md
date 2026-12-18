# skdesk

[![CI](https://github.com/domehahn/skdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/domehahn/skdesk/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/domehahn/skdesk.svg)](https://pkg.go.dev/github.com/domehahn/skdesk)
[![Go Version](https://img.shields.io/github/go-mod/go-version/domehahn/skdesk)](https://github.com/domehahn/skdesk/blob/main/go.mod)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/domehahn/skdesk/blob/main/LICENSE)
[![Status](https://img.shields.io/badge/Status-pre--production-orange.svg)](#status-what-is-and-is-not-done)

`skdesk` is the human approval desk of the skill supply chain. Authenticated reviewers approve review items (an artifact that skgate
answered `REVIEW_REQUIRED` for), and skdesk issues the signed approval that **skgate verifies**: a DSSE envelope of payloadType
`application/vnd.skgate.approval.v1+json`, signed with the approver's own key, which is held in OpenBao Transit.

The previous prototype was replaced in 0.2.0. It was in-memory, seeded a fake ticket, had no approve route and no authentication, and signed raw
Ed25519 over `sha256(payload)`, which no verifier in the chain accepts. See [CHANGELOG.md](CHANGELOG.md).

## What skdesk does

| | |
|---|---|
| **Approval format** | DSSE, `application/vnd.skgate.approval.v1+json`, Ed25519 over `PAE(type, payload)`. The payload is exactly skgate's `ApprovalPayload` (`approval_id`, `subject_digest`, `environment`, `capability`, `policy_digest`, `approved_at`, `expires_at`). It is validated against the vendored skillspec schema (`pkg/approval/schema`, pinned to skillspec commit `6193318a` with its sha256). Default validity is 1 h, capped by configuration (at most 7 d). |
| **Verified by skgate** | `test/skgatecompat` runs **skgate's own** `verifyApproval`, `ApprovalDigest` and `SignApproval` (skgate `7d865885`, imported as a Go module pseudo-version) on approvals made by the real skdesk workflow. The cases include acceptance, two-person envelopes, a byte-identical re-signature, and refusal for self-approval, expiry, environment, tenant, digest, policy, capability, tampering and an unknown key. Before releasing an envelope, skdesk also checks it with a faithful port of that verifier. |
| **Approver identity** | Each approver has a separate key. Its key id is `jwt:<sub>`, the name skgate gives a JWT principal, so skgate's own SoD check (signing key ≠ requester) compares like with like. The tenant and environment binding comes from the key scope that skgate pins (`scope.tenants`, `scope.environments`). |
| **Key set for skgate** | `GET /api/v1/keyset` or `skdesk keyset --config …` prints the `approver_keys` entries in skgate's `TrustedKey` shape (`purpose: approver`, `algorithm: ed25519`, PEM, scope, validity), ready for a skgate policy or trust-registry bundle. |
| **Authentication** | Generic OIDC: authorization code + PKCE S256, nonce, state bound to the browser, and strict ID-token checks (RS256/ES256 only, iss, aud/azp, exp, iat, nonce, `auth_time`). Roles (`viewer`, `requester`, `approver`, `admin`) come from IdP groups. There is no anonymous mode and no local password. |
| **Approving** | Requires the `approver` role, a multi-factor login (`acr` in `oidc.required_acr` or an `amr` in `oidc.mfa_amr`) and an `auth_time` no older than `oidc.max_auth_age_seconds` (default 15 min). A stale login is sent back to the IdP with `max_age=0&prompt=login`. |
| **Separation of duties** | The approver must not be the requester, the skgate requester principal, the author or the publisher of the item. Identities are compared by sub, email and username, case-insensitively. The two-person rule requires two **distinct** approvers for the configured production environments. It is on by default in production mode and cannot be disabled there. Each approver signs with their own key when they approve, and the envelope is released only when the quorum is complete. |
| **Key custody** | OpenBao/Vault Transit (`/v1/<mount>/keys/<key>`, `/v1/<mount>/sign/<key>`, the same contract as skgate's `TransitKeySigner`): https only (plain http only to loopback), version pinned, every signature verified locally. Key files are for development only, and production mode refuses them in the configuration, the key loader and the signer. |
| **Persistence** | SQLite (pure Go driver, WAL, `synchronous=FULL`) holds items, decisions, approvals, sessions and login states. Nothing is seeded. Restart-safe. |
| **Audit** | An append-only, hash-chained audit log in the same transaction as every change. SQLite triggers refuse UPDATE and DELETE. The chain is verified at start-up (a broken chain refuses to start), by `skdesk audit-verify` and at `/audit`. Refused approvals and logins are audited too. |
| **Revocation** | An approver or admin (fresh MFA) revokes an issued approval. skdesk records the request, calls skgate `POST /api/v1/revocations` with `approval:<sha256 of the payload>`, environment and tenant, and records the outcome (`revoked` or `revocation-failed`, retryable). |
| **Web UI** | Server-rendered (`html/template`, auto-escaped). Every state change is a POST that needs the session's CSRF token. Cross-origin and cross-site POSTs are refused. A strict CSP. No GET changes state. |

The integration contract, the threat model and the configuration are in [docs/APPROVALS.md](docs/APPROVALS.md). A configuration example is in
[docs/skdesk.example.json](docs/skdesk.example.json).

## Status: what is and is not done

Done and tested locally (unit and in-process integration tests; no deployment exists):

- approvals that skgate's own verifier accepts, and that it refuses where it should;
- OIDC login, MFA, fresh-auth and role checks, tested against an in-process fake IdP;
- separation of duties and the two-person rule;
- Transit signing, tested against a loopback stub ported from skgate;
- refusal of file keys in production;
- the SQLite store, restart persistence, and detection of audit-chain tampering;
- the revocation request to skgate, tested against a fake skgate endpoint;
- CSRF protection, and no state change via GET.

Not done or not verified:

- **No real IdP and no real OpenBao were used.** The OIDC client is generic but has only run against the fake IdP. The Transit signer has only
  run against the loopback stub. A real IdP needs to be configured to emit `auth_time`, and `acr` or `amr`, and groups in the ID token
  (human dependency: IdP for skdesk).
- **No signed intake from skgate.** Items arrive through `POST /api/v1/reviews` from an authenticated requester: a service token or a human
  with the `requester` role. skdesk does not verify a signed skgate REVIEW decision. The author, publisher and skgate-requester fields are asserted
  by the requester, so separation of duties against them is only as good as the intake.
- **Tree digest and tenant are not in the signed payload.** skgate approval v1 refuses unknown members, so the payload cannot carry them. The
  tenant is bound through the approver key's `scope.tenants`. The tree digest is recorded by skdesk, in the item and the audit log, and skgate binds
  it in its own decision. A payload v2 would be needed to sign both.
- **skgate does not count signatures.** skgate verifies an approval with threshold 1. The two-person rule is enforced by skdesk, and the second
  signature is evidence, not a gate-side check.
- **Revocation needs a skgate admin token.** skgate requires the `admin` role for `POST /api/v1/revocations` and records skdesk's service
  principal as `revoked_by`. The human is recorded in the revocation reason and in skdesk's audit log. Key revocation (`key:jwt:<sub>`) is done
  at skgate directly.
- **The audit chain proves edits and gaps, not truncation of the tail.** Anchor the head hash (shown at `/audit` and by `skdesk audit-verify`)
  outside the database.
- **Single instance.** SQLite and an in-process lock: there is no HA or multi-replica mode, and no PostgreSQL backend.
- **Not consumed yet.** The ADP side (WP13a: verify the skdesk receipt against the reviewer trust root, and reference it from the lock) is not part of
  this repository.

## Quick start (development)

```bash
go install github.com/domehahn/skdesk/cmd/skdesk@latest
skdesk keygen --out alice.key --key-id jwt:alice      # development only
skdesk serve --config skdesk.json                       # see docs/skdesk.example.json
skdesk keyset --config skdesk.json                      # approver_keys to pin in skgate
skdesk audit-verify --config skdesk.json
```

## Tests

```bash
GOPRIVATE=github.com/domehahn/skgate go test -race ./...
```

`test/skgatecompat` needs the skgate module source, either from the module cache or fetched through `GOPRIVATE`. It runs a nested `go test` inside a
copy of it. `-short` skips that one test.
