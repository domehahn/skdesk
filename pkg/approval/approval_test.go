package approval_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skdesk/pkg/approval"
	"github.com/domehahn/skdesk/pkg/signer"
)

func TestSchemaPinned(t *testing.T) {
	sum := sha256.Sum256(approval.SchemaJSON)
	if hex.EncodeToString(sum[:]) != approval.SchemaSHA256 {
		t.Fatalf("vendored schema sha256 %x does not match the pin %s", sum, approval.SchemaSHA256)
	}
	pin := string(approval.SchemaPin)
	if !strings.Contains(pin, "commit: "+approval.SchemaCommit) || !strings.Contains(pin, "sha256: "+approval.SchemaSHA256) {
		t.Fatalf("schema/PIN does not record commit %s and sha256 %s", approval.SchemaCommit, approval.SchemaSHA256)
	}
	file, err := os.ReadFile(filepath.Join("schema", "skgate-approval-v1.schema.json"))
	if err != nil || string(file) != string(approval.SchemaJSON) {
		t.Fatal("embedded schema differs from the file")
	}
}

func TestSchemaValidation(t *testing.T) {
	ex, err := os.ReadFile(filepath.Join("testdata", "skillspec-example-skgate-approval-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := approval.ValidatePayload(ex); err != nil {
		t.Fatalf("the skillspec example does not validate: %v", err)
	}
	var m map[string]any
	_ = json.Unmarshal(ex, &m)
	mut := func(f func(map[string]any)) []byte {
		c := map[string]any{}
		for k, v := range m {
			c[k] = v
		}
		f(c)
		b, _ := json.Marshal(c)
		return b
	}
	bad := map[string][]byte{
		"approver member": mut(func(c map[string]any) { c["approver"] = "alice" }),
		"tenant member":   mut(func(c map[string]any) { c["tenant"] = "acme" }),
		"short digest":    mut(func(c map[string]any) { c["subject_digest"] = "b875cc1f" }),
		"upper digest":    mut(func(c map[string]any) { c["policy_digest"] = "sha256:" + strings.Repeat("A", 64) }),
		"bad id":          mut(func(c map[string]any) { c["approval_id"] = "has space" }),
		"bad time":        mut(func(c map[string]any) { c["expires_at"] = "tomorrow" }),
		"long env":        mut(func(c map[string]any) { c["environment"] = strings.Repeat("e", 64) }),
		"number":          mut(func(c map[string]any) { c["capability"] = 7 }),
		"duplicate":       []byte(`{"approval_id":"a","approval_id":"b"}`),
	}
	for f := range m {
		f := f
		bad["missing "+f] = mut(func(c map[string]any) { delete(c, f) })
	}
	for name, b := range bad {
		if err := approval.ValidatePayload(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func goldenKey() (ed25519.PrivateKey, string) {
	s := sha256.Sum256([]byte("skdesk golden approver key (published, never trust)"))
	return ed25519.NewKeyFromSeed(s[:]), "jwt:golden-approver"
}

func goldenPayload() approval.Payload {
	at := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	return approval.Payload{ApprovalID: "skdesk:rev-000000000000000000000001:golden", SubjectDigest: "sha256:" + strings.Repeat("b8", 32),
		Environment: "production", Capability: approval.ReviewCapability, PolicyDigest: "sha256:" + strings.Repeat("3f", 32),
		ApprovedAt: at, ExpiresAt: at.Add(time.Hour)}
}

// TestGoldenEnvelope pins the exact bytes skdesk emits for a fixed key and payload (testdata/golden-approval-v1.dsse.json; the skgate
// cross-check in test/skgatecompat re-signs the same payload with skgate's SignApproval and compares byte for byte).
func TestGoldenEnvelope(t *testing.T) {
	priv, id := goldenKey()
	raw, err := approval.Marshal(goldenPayload())
	if err != nil {
		t.Fatal(err)
	}
	env, err := approval.Sign(raw, signer.NewMemorySigner(id, priv))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.MarshalIndent(env, "", "  ")
	got = append(got, '\n')
	path := filepath.Join("testdata", "golden-approval-v1.dsse.json")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		_ = os.WriteFile(path, got, 0o644)
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("golden envelope changed:\n%s", got)
	}
	tk, _ := approval.NewTrustedKey(id, priv.Public().(ed25519.PublicKey), &approval.KeyScope{Environments: []string{"production"}}, "", "")
	p := goldenPayload()
	kid, err := approval.Verify(env, []approval.TrustedKey{tk}, approval.Expect{PolicyDigest: p.PolicyDigest, SubjectDigest: p.SubjectDigest,
		Environment: p.Environment, Capability: p.Capability, Requester: "jwt:ci"}, p.ApprovedAt.Add(time.Minute))
	if err != nil || kid != id {
		t.Fatalf("golden does not verify: %v", err)
	}
	if string(raw) != `{"approval_id":"skdesk:rev-000000000000000000000001:golden","subject_digest":"sha256:`+strings.Repeat("b8", 32)+
		`","environment":"production","capability":"accept-review-verdict","policy_digest":"sha256:`+strings.Repeat("3f", 32)+
		`","approved_at":"2026-12-18T09:00:00Z","expires_at":"2026-12-18T10:00:00Z"}` {
		t.Fatalf("payload bytes %s", raw)
	}
}

func TestMarshalRefusesInvertedWindow(t *testing.T) {
	p := goldenPayload()
	p.ExpiresAt = p.ApprovedAt
	if _, err := approval.Marshal(p); err == nil {
		t.Fatal("approval without a validity window accepted")
	}
}

func TestVerifyRefusals(t *testing.T) {
	priv, id := goldenKey()
	raw, _ := approval.Marshal(goldenPayload())
	env, _ := approval.Sign(raw, signer.NewMemorySigner(id, priv))
	tk, _ := approval.NewTrustedKey(id, priv.Public().(ed25519.PublicKey), nil, "", "")
	p := goldenPayload()
	want := approval.Expect{PolicyDigest: p.PolicyDigest, SubjectDigest: p.SubjectDigest, Environment: p.Environment, Capability: p.Capability, Requester: "jwt:ci"}
	now := p.ApprovedAt.Add(time.Minute)
	other := env
	other.PayloadType = "application/vnd.skgate.decision.v1+json"
	if _, err := approval.Verify(other, []approval.TrustedKey{tk}, want, now); err == nil {
		t.Error("wrong payloadType accepted")
	}
	w := want
	w.Requester = ""
	if _, err := approval.Verify(env, []approval.TrustedKey{tk}, w, now); err == nil {
		t.Error("unknown requester accepted")
	}
	notYet := tk
	notYet.NotBefore = now.Add(time.Hour).Format(time.RFC3339)
	if _, err := approval.Verify(env, []approval.TrustedKey{notYet}, want, now); err == nil {
		t.Error("key outside its validity window accepted")
	}
	wrongPurpose := tk
	wrongPurpose.Purpose = "evidence-provider"
	if _, err := approval.Verify(env, []approval.TrustedKey{wrongPurpose}, want, now); err == nil {
		t.Error("a non-approver key accepted")
	}
	future := now.Add(-10 * time.Minute)
	if _, err := approval.Verify(env, []approval.TrustedKey{tk}, want, future); err == nil {
		t.Error("approved_at in the future accepted")
	}
}
