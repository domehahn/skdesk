package ticket_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skdesk/pkg/approval"
	"github.com/domehahn/skdesk/pkg/config"
	"github.com/domehahn/skdesk/pkg/signer"
	"github.com/domehahn/skdesk/pkg/store"
	"github.com/domehahn/skdesk/pkg/ticket"
)

// TestTicketLifecycle is the prototype's lifecycle test (create -> PENDING -> approve -> APPROVED with a signature). It was adapted because the
// prototype API encoded insecure behaviour: Approve took a free-text reviewer name and a raw private key, and the digest "sha256:abcd" is not a
// digest. Now the approver is an authenticated actor with the approver role, a multi-factor login and their own key, the requester is another
// person, and the signature is a DSSE skgate approval.
func TestTicketLifecycle(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "skdesk.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	kp, err := signer.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	priv := mustPriv(t, kp.PrivateKeyHex)
	key, err := ticket.ApproverKeyFor(config.Approver{Subject: "security-lead"}, signer.NewMemorySigner("jwt:security-lead", priv))
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := ticket.NewService(st, ticket.Options{MaxAuthAge: 15 * time.Minute, TTL: time.Hour, RequiredApprovals: func(string) int { return 1 },
		Approvers: []ticket.ApproverKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	requester := ticket.Actor{Subject: "svc:ci", Roles: []string{config.RoleRequester}, Service: true}
	tick, err := mgr.Create(ctx, requester, ticket.CreateRequest{ArtifactName: "prod-deployer", SubjectDigest: "sha256:" + strings.Repeat("ab", 32),
		Environment: "production", Reason: "Network egress to unknown domain", PolicyDigest: "sha256:" + strings.Repeat("cd", 32), Capability: "network",
		Author: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if tick.Status != ticket.StatusPending {
		t.Fatalf("expected PENDING status")
	}

	approver := ticket.Actor{Subject: "security-lead", Roles: []string{config.RoleApprover}, MFA: true, AuthTime: time.Now()}
	approved, rel, err := mgr.Approve(ctx, approver, tick.ID, "")
	if err != nil {
		t.Fatalf("approval failed: %v", err)
	}
	if approved.Status != ticket.StatusApproved {
		t.Errorf("expected APPROVED status")
	}
	if rel == nil || len(rel.Envelope) == 0 {
		t.Fatalf("expected a released approval envelope")
	}
	env, err := approval.UnmarshalEnvelope(rel.Envelope)
	if err != nil || len(env.Signatures) != 1 || env.Signatures[0].Sig == "" {
		t.Errorf("expected non-empty signature")
	}
}
