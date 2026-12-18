# skdesk approvals: contract, operation and threat model

## 1. Contract with skgate

skgate (pinned: `7d8658851104c136761cad5ceec0bac0513ee938`) verifies approvals in `internal/admission/approval.go` (`verifyApproval`):

| skgate check | what skdesk does |
|---|---|
| DSSE `payloadType` is exactly `application/vnd.skgate.approval.v1+json`, signature Ed25519 over PAE | `approval.Sign`; PAE is compared with skgate's `revfeed.PAE` in the tests |
| signer is an `approver`-purpose key of `capabilities.approver_keys` (or trust-registry `approver_keys`) whose scope permits the environment and tenant | `GET /api/v1/keyset` publishes each approver key with `purpose: approver` and the configured scope. In production both `environments` and `tenants` are mandatory. skdesk refuses to sign for an item outside the approver's key scope. |
| payload decoded strictly (unknown members, duplicate keys refused) | payload built from a struct identical to `ApprovalPayload`, validated against the vendored skillspec schema (`additionalProperties: false`) |
| `subject_digest` = the admission digest (package digest, else artifact digest) | the item's `subject_digest` |
| `environment`, `capability`, `policy_digest` bound | taken from the item. `capability` is `accept-review-verdict` for a skil REVIEW verdict, or an `approval_required` capability |
| `expires_at` set and in the future, `approved_at` not in the future and before `expires_at` | `approved_at` = time of the first approval of the round, `expires_at` = `approved_at` + `approval.ttl_seconds` (default 3600) |
| signing key id ≠ requester (SoD) | key id `jwt:<sub>` (skgate's JWT principal naming). skdesk also refuses an approver equal to the item's `skgate_requester` |
| revocation `approval:<sha256(payload)>` and `key:<id>` | `approval_digest` is computed identically, and revocation calls skgate with it |

Pinning the key set in skgate (policy file):

```json
"capabilities": {
  "approval_required": ["network"],
  "approver_keys": [ /* the approver_keys array of GET /api/v1/keyset, unchanged */ ]
}
```

With a trust registry, put the same entries in the bundle's `approver_keys`. Rotating a Transit key requires a restart of skdesk, because the version
is pinned at start, and a new entry in skgate's key set. Keep the old entry until the approvals it signed have expired.

The evaluate call to skgate carries the envelope in `approval_records`. `GET /api/v1/reviews/{id}/approval` returns it, together with
`approval_digest` and `revocation_id`.

## 2. Workflow

1. **Intake.** `POST /api/v1/reviews` from a caller with the `requester` role: a service token (`svc:*`) or a human session plus CSRF. The body
   (strict JSON) has `subject_digest`, `tree_digest`, `artifact_name`, `artifact_version`, `environment`, `tenant`, `policy_digest`, `capability`,
   `author`, `publisher`, `skgate_requester`, `skgate_decision_id` and `reason`. The requester is the authenticated caller, never a body field.
2. **Approve.** `POST /reviews/{id}/approve` (form) or `POST /api/v1/reviews/{id}/approve` (JSON with the `X-CSRF-Token` header). It refuses, and
   audits the refusal, when:
   - the caller is a service;
   - the caller lacks the `approver` role;
   - the login is not MFA, or is stale;
   - the item is not PENDING;
   - the caller is the requester, the skgate requester, the author or the publisher;
   - the caller has no key, or the key's scope does not cover the item;
   - the caller already approved this round.

   Otherwise the approver's key signs the round's payload, and the signature is stored.
3. **Release.** When the number of distinct approvers of the round reaches `required_approvals` (2 for the production environments with the
   two-person rule, else 1), skdesk assembles the envelope. Before it stores the envelope and marks the item APPROVED, it checks every signature
   with the skgate-verifier port. A round that expires before the quorum is closed (`expired-unissued`). The next approval starts a new round.
4. **Reject.** An approver must give a reason. The item becomes REJECTED, and no envelope is ever released for it.
5. **Revoke.** An approver or an admin with a fresh MFA login must give a reason. The approval goes to `revocation-requested`, then skdesk
   calls skgate, then the approval goes to `revoked` (the item becomes REVOKED) or to `revocation-failed` (which can be retried).

## 3. Configuration

See [skdesk.example.json](skdesk.example.json). Secrets are only read from files with mode `0600`:

- the OIDC client secret (optional: a PKCE public client works without one);
- the Transit token;
- the skgate admin token;
- the service tokens file, which stores sha256 hashes only.

`config.Validate` refuses the following in production mode:

- a file key;
- a disabled two-person rule;
- `insecure_cookies`;
- a non-https public URL, issuer or skgate URL;
- a missing MFA rule;
- a missing skgate (revocation must be possible);
- an approver key without explicit environment and tenant scope;
- `max_auth_age_seconds` above 3600.

The IdP must put these claims in the ID token:

- `auth_time`;
- `acr` and/or `amr`;
- a groups claim (`oidc.groups_claim`, default `groups`).

The redirect URI is `<public_url>/auth/callback`.

## 4. Threat model (summary)

| threat | control |
|---|---|
| forged approval | only Transit-held per-approver keys sign. skgate pins the public keys. The skdesk process never sees a production private key. |
| approval reused for another artifact, environment, tenant, policy or capability | signed bindings, plus the key scope for the tenant. Verified by skgate's own code in `test/skgatecompat`. |
| long-lived approval | `expires_at` is required. The TTL defaults to 1 h and is capped. |
| self-approval or author approval | SoD checks in skdesk, plus skgate's key ≠ requester check |
| one person approves alone in production | the two-person rule needs distinct subjects, with email and username aliases detected. Two signatures by two keys. |
| stolen session approves | an MFA login is required and the `auth_time` must be fresh (15 min). Sessions are server-side, the cookie is HttpOnly, `__Host-`, Secure and SameSite=Lax, and it is rotated at every login. |
| CSRF or login CSRF | a per-session CSRF token on every POST, plus Origin and Sec-Fetch-Site checks. The OIDC `state` is bound to a browser cookie and is single-use. |
| XSS | `html/template` escaping and a CSP without scripts |
| tampering with the history | the hash-chained audit log, append-only triggers, verification at start, the `/audit` page and the CLI. Anchor the head hash externally to detect truncation. |
| Transit answers with another key | the key version is pinned, every signature is verified locally, redirects are not followed, and plain http is accepted only to loopback |

Residual risks are listed in the README under "Status".
