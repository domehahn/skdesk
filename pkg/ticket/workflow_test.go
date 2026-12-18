package ticket_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domehahn/skdesk/internal/transitstub"
	"github.com/domehahn/skdesk/pkg/approval"
	"github.com/domehahn/skdesk/pkg/config"
	"github.com/domehahn/skdesk/pkg/signer"
	"github.com/domehahn/skdesk/pkg/skgateclient"
	"github.com/domehahn/skdesk/pkg/store"
	"github.com/domehahn/skdesk/pkg/ticket"
)

func mustPriv(t *testing.T, h string) ed25519.PrivateKey {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.PrivateKey(b)
}

var (
	subj   = "sha256:" + strings.Repeat("1a", 32)
	tree   = "sha256:" + strings.Repeat("2b", 32)
	policy = "sha256:" + strings.Repeat("3c", 32)
)

type fakeRevoker struct {
	mu    sync.Mutex
	got   []skgateclient.Revocation
	fail  error
	calls int
}

func (f *fakeRevoker) Revoke(_ context.Context, r skgateclient.Revocation) (skgateclient.Recorded, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.fail != nil {
		return skgateclient.Recorded{}, f.fail
	}
	f.got = append(f.got, r)
	return skgateclient.Recorded{ID: "rev-1", Digest: r.Digest, RevokedBy: "token:skdesk"}, nil
}

type env struct {
	t       *testing.T
	path    string
	st      *store.Store
	svc     *ticket.Service
	keys    []ticket.ApproverKey
	rev     *fakeRevoker
	opts    ticket.Options
	transit *transitstub.Stub
}

// newEnv makes a store and a service with approvers alice, bob and carol (Transit-held keys from a loopback stub), scoped to environments
// production/staging and tenant acme.
func newEnv(t *testing.T, twoPerson bool) *env {
	t.Helper()
	e := &env{t: t, path: filepath.Join(t.TempDir(), "skdesk.db"), rev: &fakeRevoker{}}
	e.transit = transitstub.New()
	t.Cleanup(e.transit.Close)
	for _, sub := range []string{"alice", "bob", "carol"} {
		e.transit.AddKey("skdesk-"+sub, nil)
		s, err := signer.NewTransitSigner(signer.TransitConfig{Addr: e.transit.URL, Key: "skdesk-" + sub, Token: e.transit.Token, KeyID: "jwt:" + sub})
		if err != nil {
			t.Fatal(err)
		}
		k, err := ticket.ApproverKeyFor(config.Approver{Subject: sub, Environments: []string{"production", "staging"}, Tenants: []string{"acme"}}, s)
		if err != nil {
			t.Fatal(err)
		}
		e.keys = append(e.keys, k)
	}
	e.opts = ticket.Options{MaxAuthAge: 15 * time.Minute, TTL: time.Hour, Approvers: e.keys, Revoker: e.rev,
		RequiredApprovals: func(env string) int {
			if twoPerson && env == "production" {
				return 2
			}
			return 1
		}}
	e.open()
	return e
}

func (e *env) open() {
	st, err := store.Open(e.path)
	if err != nil {
		e.t.Fatal(err)
	}
	e.st = st
	e.t.Cleanup(func() { st.Close() })
	svc, err := ticket.NewService(st, e.opts)
	if err != nil {
		e.t.Fatal(err)
	}
	e.svc = svc
}

func (e *env) restart() {
	e.st.Close()
	e.open()
}

func human(sub string, roles ...string) ticket.Actor {
	return ticket.Actor{Subject: sub, Email: sub + "@example.com", Roles: roles, MFA: true, ACR: "mfa", AuthTime: time.Now().Add(-time.Minute)}
}

var requesterSvc = ticket.Actor{Subject: "svc:adp", Roles: []string{config.RoleRequester}, Service: true}

func (e *env) create(envName string, mod ...func(*ticket.CreateRequest)) store.Item {
	e.t.Helper()
	r := ticket.CreateRequest{SubjectDigest: subj, TreeDigest: tree, ArtifactName: "acme/deployer", ArtifactVersion: "1.2.0", Environment: envName,
		Tenant: "acme", PolicyDigest: policy, Capability: approval.ReviewCapability, Author: "dave", Publisher: "erin@example.com",
		SkgateRequester: "jwt:svc-adp", SkgateDecisionID: "dec-1", Reason: "skil verdict REVIEW: one low finding"}
	for _, m := range mod {
		m(&r)
	}
	it, err := e.svc.Create(context.Background(), requesterSvc, r)
	if err != nil {
		e.t.Fatal(err)
	}
	return it
}

func (e *env) trusted() []approval.TrustedKey { return e.svc.KeySet().ApproverKeys }

func (e *env) expect(it store.Item) approval.Expect {
	return approval.Expect{PolicyDigest: it.PolicyDigest, SubjectDigest: it.SubjectDigest, Environment: it.Environment, Tenant: it.Tenant,
		Capability: it.Capability, Requester: it.SkgateRequester}
}

func TestApproveIssuesSkgateApproval(t *testing.T) {
	e := newEnv(t, false)
	it := e.create("staging")
	got, rel, err := e.svc.Approve(context.Background(), human("alice", config.RoleApprover), it.ID, "looks fine")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.StatusApproved || rel == nil {
		t.Fatalf("status %s, released %v", got.Status, rel != nil)
	}
	envl, err := approval.UnmarshalEnvelope(rel.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if envl.PayloadType != approval.PayloadType {
		t.Fatalf("payloadType %q", envl.PayloadType)
	}
	keyID, err := approval.Verify(envl, e.trusted(), e.expect(it), time.Now())
	if err != nil || keyID != "jwt:alice" {
		t.Fatalf("verify: %v %q", err, keyID)
	}
	p, err := approval.UnmarshalPayload(mustB64(t, envl.Payload))
	if err != nil {
		t.Fatal(err)
	}
	if p.ExpiresAt.Sub(p.ApprovedAt) != time.Hour || p.SubjectDigest != subj || p.Environment != "staging" || p.PolicyDigest != policy {
		t.Fatalf("payload %+v", p)
	}
	if dig, _ := approval.Digest(envl); dig != rel.Digest {
		t.Fatalf("digest %s != %s", dig, rel.Digest)
	}
	// the approval is bound: another environment, tenant, digest, policy, capability or requester=approver is refused
	for name, mut := range map[string]func(*approval.Expect){
		"environment": func(x *approval.Expect) { x.Environment = "production" },
		"tenant":      func(x *approval.Expect) { x.Tenant = "other" },
		"digest":      func(x *approval.Expect) { x.SubjectDigest = tree },
		"policy":      func(x *approval.Expect) { x.PolicyDigest = subj },
		"capability":  func(x *approval.Expect) { x.Capability = "network" },
		"self":        func(x *approval.Expect) { x.Requester = "jwt:alice" },
	} {
		x := e.expect(it)
		mut(&x)
		if _, err := approval.Verify(envl, e.trusted(), x, time.Now()); err == nil {
			t.Errorf("%s: a mismatched approval verified", name)
		}
	}
	if _, err := approval.Verify(envl, e.trusted(), e.expect(it), time.Now().Add(61*time.Minute)); err == nil {
		t.Error("an expired approval verified")
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := approvalB64(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRefusals(t *testing.T) {
	e := newEnv(t, false)
	ctx := context.Background()
	cases := []struct {
		name  string
		actor ticket.Actor
		want  error
	}{
		{"service", ticket.Actor{Subject: "svc:adp", Roles: []string{config.RoleApprover}, Service: true, MFA: true, AuthTime: time.Now()}, ticket.ErrForbidden},
		{"unauthenticated", ticket.Actor{}, ticket.ErrForbidden},
		{"wrong role", human("alice", config.RoleViewer, config.RoleRequester, config.RoleAdmin), ticket.ErrForbidden},
		{"no mfa", func() ticket.Actor { a := human("alice", config.RoleApprover); a.MFA = false; return a }(), ticket.ErrStepUp},
		{"stale auth", func() ticket.Actor {
			a := human("alice", config.RoleApprover)
			a.AuthTime = time.Now().Add(-16 * time.Minute)
			return a
		}(), ticket.ErrStepUp},
		{"auth in future", func() ticket.Actor {
			a := human("alice", config.RoleApprover)
			a.AuthTime = time.Now().Add(time.Hour)
			return a
		}(), ticket.ErrStepUp},
		{"author", human("dave", config.RoleApprover), ticket.ErrSoD},
		{"publisher by email", ticket.Actor{Subject: "u-77", Email: "Erin@Example.com", Roles: []string{config.RoleApprover}, MFA: true, AuthTime: time.Now()}, ticket.ErrSoD},
		{"skgate requester", human("svc-adp", config.RoleApprover), ticket.ErrSoD},
		{"no approver key", human("mallory", config.RoleApprover), ticket.ErrNoApproverKy},
	}
	it := e.create("staging")
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, rel, err := e.svc.Approve(ctx, c.actor, it.ID, "")
			if !errors.Is(err, c.want) || rel != nil {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	d, _ := e.svc.Get(ctx, it.ID)
	if d.Item.Status != store.StatusPending || len(d.Decisions) != 0 || len(d.Approvals) != 0 {
		t.Fatalf("a refused approval changed state: %+v", d)
	}
	// every refusal is audited
	log, _ := e.st.AuditLog(ctx, it.ID)
	refused := 0
	for _, a := range log {
		if a.Action == "review.approve.refused" {
			refused++
		}
	}
	if refused != len(cases) {
		t.Fatalf("%d refusals audited, want %d", refused, len(cases))
	}
}

func TestSelfApprovalRefused(t *testing.T) {
	e := newEnv(t, false)
	// a human requester (alice, who also holds the approver role) cannot approve her own request
	it, err := e.svc.Create(context.Background(), human("alice", config.RoleRequester, config.RoleApprover), ticket.CreateRequest{SubjectDigest: subj,
		ArtifactName: "x", Environment: "staging", Tenant: "acme", PolicyDigest: policy, Capability: "network", Author: "dave"})
	if err != nil {
		t.Fatal(err)
	}
	if it.Requester != "alice" {
		t.Fatalf("requester %q (must come from the authenticated caller)", it.Requester)
	}
	if _, _, err := e.svc.Approve(context.Background(), human("alice", config.RoleApprover), it.ID, ""); !errors.Is(err, ticket.ErrSoD) {
		t.Fatalf("self-approval: %v", err)
	}
	if _, _, err := e.svc.Approve(context.Background(), human("bob", config.RoleApprover), it.ID, ""); err != nil {
		t.Fatalf("another approver: %v", err)
	}
}

func TestKeyScopeRefused(t *testing.T) {
	e := newEnv(t, false)
	it := e.create("staging", func(r *ticket.CreateRequest) { r.Tenant = "globex" })
	if _, _, err := e.svc.Approve(context.Background(), human("alice", config.RoleApprover), it.ID, ""); !errors.Is(err, ticket.ErrForbidden) {
		t.Fatalf("approval outside the key's tenant scope: %v", err)
	}
	it = e.create("dev")
	if _, _, err := e.svc.Approve(context.Background(), human("alice", config.RoleApprover), it.ID, ""); !errors.Is(err, ticket.ErrForbidden) {
		t.Fatalf("approval outside the key's environment scope: %v", err)
	}
}

func TestTwoPersonRule(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	it := e.create("production")
	if it.RequiredApprovals != 2 {
		t.Fatalf("required %d", it.RequiredApprovals)
	}
	got, rel, err := e.svc.Approve(ctx, human("alice", config.RoleApprover), it.ID, "")
	if err != nil || rel != nil || got.Status != store.StatusPending {
		t.Fatalf("first approval released something: %v %v %s", err, rel != nil, got.Status)
	}
	if _, err := e.svc.IssuedApproval(ctx, it.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("an approval is retrievable before the second approver")
	}
	// the same person twice does not count
	if _, _, err := e.svc.Approve(ctx, human("alice", config.RoleApprover), it.ID, ""); !errors.Is(err, ticket.ErrConflict) {
		t.Fatalf("second approval by the same person: %v", err)
	}
	// nor the same person under another identifier (email)
	same := ticket.Actor{Subject: "alice", Email: "alice@example.com", Roles: []string{config.RoleApprover}, MFA: true, AuthTime: time.Now()}
	if _, _, err := e.svc.Approve(ctx, same, it.ID, ""); !errors.Is(err, ticket.ErrConflict) {
		t.Fatalf("second approval by the same person: %v", err)
	}
	got, rel, err = e.svc.Approve(ctx, human("bob", config.RoleApprover), it.ID, "")
	if err != nil || rel == nil || got.Status != store.StatusApproved {
		t.Fatalf("second approver: %v", err)
	}
	envl, _ := approval.UnmarshalEnvelope(rel.Envelope)
	if len(envl.Signatures) != 2 || envl.Signatures[0].KeyID != "jwt:alice" || envl.Signatures[1].KeyID != "jwt:bob" {
		t.Fatalf("signatures %+v", envl.Signatures)
	}
	// each signature verifies on its own
	for _, s := range envl.Signatures {
		one := envl
		one.Signatures = []approval.Signature{s}
		if id, err := approval.Verify(one, e.trusted(), e.expect(it), time.Now()); err != nil || id != s.KeyID {
			t.Fatalf("signature %s: %v", s.KeyID, err)
		}
	}
	if _, _, err := e.svc.Approve(ctx, human("carol", config.RoleApprover), it.ID, ""); !errors.Is(err, ticket.ErrConflict) {
		t.Fatalf("approving an approved item: %v", err)
	}
}

func TestTwoPersonRoundExpires(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	it := e.create("production")
	if _, _, err := e.svc.Approve(ctx, human("alice", config.RoleApprover), it.ID, ""); err != nil {
		t.Fatal(err)
	}
	// two hours later the first round has expired: bob's approval starts a new round and alone releases nothing
	later := time.Now().Add(2 * time.Hour)
	e.st.SetClock(func() time.Time { return later })
	bob := human("bob", config.RoleApprover)
	bob.AuthTime = later.Add(-time.Minute)
	_, rel, err := e.svc.Approve(ctx, bob, it.ID, "")
	if err != nil || rel != nil {
		t.Fatalf("approval after expiry: %v released=%v", err, rel != nil)
	}
	d, _ := e.svc.Get(ctx, it.ID)
	if len(d.Approvals) != 2 || d.Approvals[0].Status != store.ApprovalExpiredUnissued || d.Approvals[1].Status != store.ApprovalCollecting {
		t.Fatalf("approvals %+v", d.Approvals)
	}
}

func TestReject(t *testing.T) {
	e := newEnv(t, false)
	ctx := context.Background()
	it := e.create("staging")
	if _, err := e.svc.Reject(ctx, human("alice", config.RoleApprover), it.ID, ""); !errors.Is(err, ticket.ErrInvalid) {
		t.Fatalf("reject without reason: %v", err)
	}
	if _, err := e.svc.Reject(ctx, human("alice", config.RoleViewer), it.ID, "no"); !errors.Is(err, ticket.ErrForbidden) {
		t.Fatalf("reject by viewer: %v", err)
	}
	got, err := e.svc.Reject(ctx, human("alice", config.RoleApprover), it.ID, "too risky")
	if err != nil || got.Status != store.StatusRejected {
		t.Fatalf("reject: %v", err)
	}
	if _, _, err := e.svc.Approve(ctx, human("bob", config.RoleApprover), it.ID, ""); !errors.Is(err, ticket.ErrConflict) {
		t.Fatalf("approve after reject: %v", err)
	}
}

func TestRevocation(t *testing.T) {
	e := newEnv(t, false)
	ctx := context.Background()
	it := e.create("staging")
	_, rel, err := e.svc.Approve(ctx, human("alice", config.RoleApprover), it.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RequestRevocation(ctx, human("vic", config.RoleViewer), rel.ApprovalID, "x"); !errors.Is(err, ticket.ErrForbidden) {
		t.Fatalf("revocation by a viewer: %v", err)
	}
	if _, err := e.svc.RequestRevocation(ctx, requesterSvc, rel.ApprovalID, "x"); !errors.Is(err, ticket.ErrForbidden) {
		t.Fatalf("revocation by a service: %v", err)
	}
	stale := human("root", config.RoleAdmin)
	stale.AuthTime = time.Now().Add(-time.Hour)
	if _, err := e.svc.RequestRevocation(ctx, stale, rel.ApprovalID, "x"); !errors.Is(err, ticket.ErrStepUp) {
		t.Fatalf("revocation with stale auth: %v", err)
	}
	if e.rev.calls != 0 {
		t.Fatal("skgate called for a refused revocation")
	}
	// skgate down: revocation-failed, retryable
	e.rev.fail = errors.New("connection refused")
	a, err := e.svc.RequestRevocation(ctx, human("root", config.RoleAdmin), rel.ApprovalID, "key compromise")
	if !errors.Is(err, ticket.ErrUnavailable) || a.Status != store.ApprovalRevocationFailed {
		t.Fatalf("failed revocation: %v %s", err, a.Status)
	}
	e.rev.fail = nil
	a, err = e.svc.RequestRevocation(ctx, human("root", config.RoleAdmin), rel.ApprovalID, "key compromise")
	if err != nil || a.Status != store.ApprovalRevoked {
		t.Fatalf("revocation: %v %s", err, a.Status)
	}
	if len(e.rev.got) != 1 {
		t.Fatalf("skgate revocations %+v", e.rev.got)
	}
	r := e.rev.got[0]
	if r.Digest != "approval:"+rel.Digest || r.Environment != "staging" || r.Tenant != "acme" || !strings.Contains(r.Reason, "root") {
		t.Fatalf("skgate revocation %+v", r)
	}
	d, _ := e.svc.Get(ctx, it.ID)
	if d.Item.Status != store.StatusRevoked {
		t.Fatalf("item %s", d.Item.Status)
	}
	if _, err := e.svc.RequestRevocation(ctx, human("root", config.RoleAdmin), rel.ApprovalID, "again"); !errors.Is(err, ticket.ErrConflict) {
		t.Fatalf("second revocation: %v", err)
	}
}

func TestRestartPersistence(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	it := e.create("production")
	if _, _, err := e.svc.Approve(ctx, human("alice", config.RoleApprover), it.ID, ""); err != nil {
		t.Fatal(err)
	}
	e.restart()
	// the first approval survived the restart: alice still cannot approve twice, and bob completes the two-person rule
	if _, _, err := e.svc.Approve(ctx, human("alice", config.RoleApprover), it.ID, ""); !errors.Is(err, ticket.ErrConflict) {
		t.Fatalf("after restart: %v", err)
	}
	_, rel, err := e.svc.Approve(ctx, human("bob", config.RoleApprover), it.ID, "")
	if err != nil || rel == nil {
		t.Fatalf("after restart: %v", err)
	}
	e.restart()
	a, err := e.svc.IssuedApproval(ctx, it.ID)
	if err != nil || string(a.Envelope) != string(rel.Envelope) {
		t.Fatalf("issued approval lost on restart: %v", err)
	}
	items, _ := e.svc.List(ctx)
	if len(items) != 1 || items[0].Status != store.StatusApproved {
		t.Fatalf("items after restart %+v", items)
	}
	if n, _, err := e.st.VerifyAudit(ctx); err != nil || n < 4 {
		t.Fatalf("audit after restart: %d %v", n, err)
	}
}

func TestAuditChainTamperDetected(t *testing.T) {
	e := newEnv(t, false)
	ctx := context.Background()
	it := e.create("staging")
	if _, _, err := e.svc.Approve(ctx, human("alice", config.RoleApprover), it.ID, ""); err != nil {
		t.Fatal(err)
	}
	n, _, err := e.st.VerifyAudit(ctx)
	if err != nil || n < 3 {
		t.Fatalf("clean chain: %d %v", n, err)
	}
	// the database refuses edits and deletes of audit rows
	if _, err := e.st.DB().Exec(`UPDATE audit SET actor = 'mallory' WHERE seq = 2`); err == nil {
		t.Fatal("audit row updated")
	}
	if _, err := e.st.DB().Exec(`DELETE FROM audit WHERE seq = 1`); err == nil {
		t.Fatal("audit row deleted")
	}
	// an attacker with raw database access drops the guard and edits an entry: the chain no longer verifies
	for _, q := range []string{`DROP TRIGGER audit_no_update`, `UPDATE audit SET actor = 'mallory' WHERE seq = 2`} {
		if _, err := e.st.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := e.st.VerifyAudit(ctx); !errors.Is(err, store.ErrAuditTampered) {
		t.Fatalf("tampered chain verified: %v", err)
	}
}

func TestAuditChainDeletionDetected(t *testing.T) {
	e := newEnv(t, false)
	ctx := context.Background()
	e.create("staging")
	e.create("staging")
	for _, q := range []string{`DROP TRIGGER audit_no_delete`, `DELETE FROM audit WHERE seq = 1`} {
		if _, err := e.st.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := e.st.VerifyAudit(ctx); !errors.Is(err, store.ErrAuditTampered) {
		t.Fatalf("chain with a deleted entry verified: %v", err)
	}
}

func TestCreateValidation(t *testing.T) {
	e := newEnv(t, false)
	ctx := context.Background()
	ok := ticket.CreateRequest{SubjectDigest: subj, ArtifactName: "x", Environment: "staging", PolicyDigest: policy, Capability: "network", Author: "dave"}
	if _, err := e.svc.Create(ctx, human("alice", config.RoleApprover), ok); !errors.Is(err, ticket.ErrForbidden) {
		t.Fatalf("create without requester role: %v", err)
	}
	for name, mut := range map[string]func(*ticket.CreateRequest){
		"digest":  func(r *ticket.CreateRequest) { r.SubjectDigest = "sha256:abcd" },
		"tree":    func(r *ticket.CreateRequest) { r.TreeDigest = "abc" },
		"policy":  func(r *ticket.CreateRequest) { r.PolicyDigest = "" },
		"env":     func(r *ticket.CreateRequest) { r.Environment = "" },
		"author":  func(r *ticket.CreateRequest) { r.Author = " " },
		"cap":     func(r *ticket.CreateRequest) { r.Capability = "" },
		"longenv": func(r *ticket.CreateRequest) { r.Environment = strings.Repeat("e", 64) },
	} {
		r := ok
		mut(&r)
		if _, err := e.svc.Create(ctx, requesterSvc, r); !errors.Is(err, ticket.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTransitMisbehaviourRefused(t *testing.T) {
	e := newEnv(t, false)
	it := e.create("staging")
	e.transit.Misbehave = func(sig string) string { return sig[:len(sig)-6] + "AAAAA=" }
	if _, rel, err := e.svc.Approve(context.Background(), human("alice", config.RoleApprover), it.ID, ""); !errors.Is(err, ticket.ErrUnavailable) || rel != nil {
		t.Fatalf("a bad Transit signature was used: %v", err)
	}
	e.transit.Misbehave = nil
	e.transit.FailSign.Store(true)
	if _, _, err := e.svc.Approve(context.Background(), human("alice", config.RoleApprover), it.ID, ""); !errors.Is(err, ticket.ErrUnavailable) {
		t.Fatalf("Transit down: %v", err)
	}
	d, _ := e.svc.Get(context.Background(), it.ID)
	if d.Item.Status != store.StatusPending || len(d.Decisions) != 0 {
		t.Fatal("state changed without a signature")
	}
}

func approvalB64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
