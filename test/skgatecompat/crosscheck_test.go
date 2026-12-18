// Package skgatecompat runs skgate's OWN approval verification code on approvals produced by skdesk.
//
// skgate's verifier (verifyApproval, attestation.VerifyDSSEFor, ApprovalDigest, SignApproval) lives in internal packages that another module
// cannot import. The test therefore takes the skgate module source at the version pinned in go.mod (a pseudo-version of skgate main, fetched
// like any dependency; GOPRIVATE=github.com/domehahn/skgate when the module proxy cannot serve it), copies it to a temporary directory, adds one
// test file to skgate's internal/admission package and runs `go test` there. That nested test feeds every skdesk-produced envelope below through
// skgate's unexported verifyApproval and compares the result with what skdesk expects, and re-signs skdesk's payload with skgate's
// SignApproval to show the envelopes are byte-identical.
package skgatecompat_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"

	"github.com/domehahn/skdesk/pkg/approval"
	"github.com/domehahn/skdesk/pkg/config"
	"github.com/domehahn/skdesk/pkg/signer"
	"github.com/domehahn/skdesk/pkg/store"
	"github.com/domehahn/skdesk/pkg/ticket"
)

type xcase struct {
	Name          string                `json:"name"`
	Envelope      approval.Envelope     `json:"envelope"`
	ApproverKeys  []approval.TrustedKey `json:"approver_keys"`
	PolicyDigest  string                `json:"policy_digest"`
	SubjectDigest string                `json:"subject_digest"`
	Environment   string                `json:"environment"`
	Tenant        string                `json:"tenant"`
	Capability    string                `json:"capability"`
	Requester     string                `json:"requester"`
	Now           time.Time             `json:"now"`
	WantOK        bool                  `json:"want_ok"`
	WantKeyID     string                `json:"want_key_id,omitempty"`
	WantErr       string                `json:"want_err,omitempty"`
	WantDigest    string                `json:"want_digest"`
	// ResignSeedHex, when set, makes the nested test re-sign the payload with skgate's SignApproval and compare the envelope byte for byte.
	ResignSeedHex string `json:"resign_seed_hex,omitempty"`
}

const nestedTest = `package admission

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/policy"
)

type skdeskCase struct {
	Name          string                    ` + "`json:\"name\"`" + `
	Envelope      attestation.DSSEEnvelope  ` + "`json:\"envelope\"`" + `
	ApproverKeys  []attestation.TrustedKey  ` + "`json:\"approver_keys\"`" + `
	PolicyDigest  string                    ` + "`json:\"policy_digest\"`" + `
	SubjectDigest string                    ` + "`json:\"subject_digest\"`" + `
	Environment   string                    ` + "`json:\"environment\"`" + `
	Tenant        string                    ` + "`json:\"tenant\"`" + `
	Capability    string                    ` + "`json:\"capability\"`" + `
	Requester     string                    ` + "`json:\"requester\"`" + `
	Now           time.Time                 ` + "`json:\"now\"`" + `
	WantOK        bool                      ` + "`json:\"want_ok\"`" + `
	WantKeyID     string                    ` + "`json:\"want_key_id\"`" + `
	WantErr       string                    ` + "`json:\"want_err\"`" + `
	WantDigest    string                    ` + "`json:\"want_digest\"`" + `
	ResignSeedHex string                    ` + "`json:\"resign_seed_hex\"`" + `
}

func TestSkdeskCrosscheck(t *testing.T) {
	b, err := os.ReadFile(os.Getenv("SKDESK_CROSSCHECK_FIXTURE"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []skdeskCase
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			var p policy.Policy
			p.Capabilities.ApproverKeys = c.ApproverKeys
			keyID, verr := verifyApproval(attestation.NewVerifier(), c.Envelope, p, c.PolicyDigest, c.SubjectDigest, c.Environment, c.Tenant, c.Capability, c.Requester, c.Now)
			err := verr
			if c.WantOK {
				if err != nil {
					t.Fatalf("skgate refused a skdesk approval: %v", err)
				}
				if keyID != c.WantKeyID {
					t.Fatalf("skgate attributes the approval to %q, want %q", keyID, c.WantKeyID)
				}
			} else {
				if err == nil {
					t.Fatalf("skgate accepted an approval skdesk expects refused")
				}
				if !strings.Contains(err.Error(), c.WantErr) {
					t.Fatalf("skgate refused with %q, want %q", err, c.WantErr)
				}
			}
			dig, err := ApprovalDigest(c.Envelope)
			if err != nil || dig != c.WantDigest {
				t.Fatalf("ApprovalDigest %q (%v), skdesk says %q", dig, err, c.WantDigest)
			}
			if c.ResignSeedHex != "" {
				seed, _ := hex.DecodeString(c.ResignSeedHex)
				raw, _ := base64.StdEncoding.DecodeString(c.Envelope.Payload)
				var ap ApprovalPayload
				if err := json.Unmarshal(raw, &ap); err != nil {
					t.Fatal(err)
				}
				env, err := SignApproval(ap, ed25519.NewKeyFromSeed(seed), c.Envelope.Signatures[0].KeyID)
				if err != nil {
					t.Fatal(err)
				}
				got, _ := json.Marshal(env)
				want, _ := json.Marshal(c.Envelope)
				if string(got) != string(want) {
					t.Fatalf("skgate SignApproval produces\n%s\nskdesk produced\n%s", got, want)
				}
			}
			t.Logf("skgate verifyApproval on skdesk output: key=%q err=%v", keyID, verr)
		})
	}
}
`

var (
	subjectDigest = "sha256:" + strings.Repeat("a1", 32)
	treeDigest    = "sha256:" + strings.Repeat("b2", 32)
	policyDigest  = "sha256:" + strings.Repeat("c3", 32)
)

func seed(name string) []byte {
	s := sha256.Sum256([]byte("skdesk crosscheck test key (never trust): " + name))
	return s[:]
}

// produce runs the real skdesk workflow (store, ticket service, two-person rule) and returns the issued envelope, the key set and the item.
func produce(t *testing.T) (approval.Envelope, approval.Envelope, []approval.TrustedKey, store.Item) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "skdesk.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var keys []ticket.ApproverKey
	for _, sub := range []string{"alice", "bob"} {
		s := signer.NewMemorySigner("jwt:"+sub, ed25519.NewKeyFromSeed(seed(sub)))
		k, err := ticket.ApproverKeyFor(config.Approver{Subject: sub, Environments: []string{"production", "staging"}, Tenants: []string{"acme"}}, s)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	svc, err := ticket.NewService(st, ticket.Options{MaxAuthAge: 15 * time.Minute, TTL: time.Hour, Approvers: keys,
		RequiredApprovals: func(env string) int {
			if env == "production" {
				return 2
			}
			return 1
		}})
	if err != nil {
		t.Fatal(err)
	}
	req := ticket.Actor{Subject: "svc:adp", Roles: []string{config.RoleRequester}, Service: true}
	mk := func(env string) store.Item {
		it, err := svc.Create(ctx, req, ticket.CreateRequest{SubjectDigest: subjectDigest, TreeDigest: treeDigest, ArtifactName: "acme/skill",
			Environment: env, Tenant: "acme", PolicyDigest: policyDigest, Capability: approval.ReviewCapability, Author: "dave",
			SkgateRequester: "jwt:adp-ci"})
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	human := func(sub string) ticket.Actor {
		return ticket.Actor{Subject: sub, Roles: []string{config.RoleApprover}, MFA: true, AuthTime: time.Now()}
	}
	single := mk("staging")
	_, rel1, err := svc.Approve(ctx, human("alice"), single.ID, "")
	if err != nil || rel1 == nil {
		t.Fatalf("single approval: %v", err)
	}
	two := mk("production")
	if _, _, err := svc.Approve(ctx, human("alice"), two.ID, ""); err != nil {
		t.Fatal(err)
	}
	_, rel2, err := svc.Approve(ctx, human("bob"), two.ID, "")
	if err != nil || rel2 == nil {
		t.Fatalf("two-person approval: %v", err)
	}
	e1, _ := approval.UnmarshalEnvelope(rel1.Envelope)
	e2, _ := approval.UnmarshalEnvelope(rel2.Envelope)
	return e1, e2, svc.KeySet().ApproverKeys, single
}

func TestPAEMatchesSkgate(t *testing.T) {
	p := []byte(`{"a":1}`)
	if !bytes.Equal(approval.PAE(approval.PayloadType, p), revfeed.PAE(approval.PayloadType, p)) ||
		!bytes.Equal(signer.PAE(approval.PayloadType, p), revfeed.PAE(approval.PayloadType, p)) {
		t.Fatal("skdesk PAE differs from skgate's")
	}
}

func goBinary() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return filepath.Join(runtime.GOROOT(), "bin", "go")
}

func TestSkgateVerifiesSkdeskApprovals(t *testing.T) {
	if testing.Short() {
		t.Skip("runs skgate's own test toolchain; skipped with -short")
	}
	single, two, keys, it := produce(t)
	now := time.Now().UTC()
	d1, _ := approval.Digest(single)
	d2, _ := approval.Digest(two)
	base := xcase{ApproverKeys: keys, PolicyDigest: policyDigest, SubjectDigest: subjectDigest, Environment: "staging", Tenant: "acme",
		Capability: approval.ReviewCapability, Requester: "jwt:adp-ci", Now: now, Envelope: single, WantDigest: d1}
	with := func(name string, ok bool, keyOrErr string, mut func(*xcase)) xcase {
		c := base
		c.Name, c.WantOK = name, ok
		if ok {
			c.WantKeyID = keyOrErr
		} else {
			c.WantErr = keyOrErr
		}
		if mut != nil {
			mut(&c)
		}
		return c
	}
	tampered := single
	raw, _ := base64.StdEncoding.DecodeString(single.Payload)
	tampered.Payload = base64.StdEncoding.EncodeToString(bytes.Replace(raw, []byte(`"staging"`), []byte(`"stagin2"`), 1))
	dt, _ := approval.Digest(tampered)
	cases := []xcase{
		with("single-approver-accepted", true, "jwt:alice", func(c *xcase) { c.ResignSeedHex = hex.EncodeToString(seed("alice")) }),
		with("two-person-accepted", true, "jwt:alice", func(c *xcase) { c.Envelope, c.Environment, c.WantDigest = two, "production", d2 }),
		with("self-approval-refused", false, "separation of duties", func(c *xcase) { c.Requester = "jwt:alice" }),
		with("expired-refused", false, "expired", func(c *xcase) { c.Now = now.Add(2 * time.Hour) }),
		with("other-environment-refused", false, "no trusted key", func(c *xcase) { c.Environment = "dev" }),
		with("other-tenant-refused", false, "no trusted key", func(c *xcase) { c.Tenant = "globex" }),
		with("environment-binding-refused", false, "not bound to this environment", func(c *xcase) { c.Environment = "production" }),
		with("other-digest-refused", false, "another artifact digest", func(c *xcase) { c.SubjectDigest = treeDigest }),
		with("other-policy-refused", false, "another policy", func(c *xcase) { c.PolicyDigest = subjectDigest }),
		with("other-capability-refused", false, "another capability", func(c *xcase) { c.Capability = "network" }),
		with("tampered-refused", false, "signature", func(c *xcase) { c.Envelope, c.WantDigest = tampered, dt }),
		with("unknown-key-refused", false, "signature", func(c *xcase) { c.ApproverKeys = keys[1:] }),
	}
	// the committed golden vector of pkg/approval (fixed key, fixed times)
	gb, err := os.ReadFile(filepath.Join("..", "..", "pkg", "approval", "testdata", "golden-approval-v1.dsse.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden approval.Envelope
	if err := json.Unmarshal(gb, &golden); err != nil {
		t.Fatal(err)
	}
	gs := sha256.Sum256([]byte("skdesk golden approver key (published, never trust)"))
	gk, _ := approval.NewTrustedKey("jwt:golden-approver", ed25519.NewKeyFromSeed(gs[:]).Public().(ed25519.PublicKey), nil, "", "")
	gd, _ := approval.Digest(golden)
	cases = append(cases, xcase{Name: "golden-vector-accepted", Envelope: golden, ApproverKeys: []approval.TrustedKey{gk},
		PolicyDigest: "sha256:" + strings.Repeat("3f", 32), SubjectDigest: "sha256:" + strings.Repeat("b8", 32), Environment: "production",
		Capability: approval.ReviewCapability, Requester: "jwt:ci", Now: time.Date(2026, 12, 18, 9, 1, 0, 0, time.UTC), WantOK: true,
		WantKeyID: "jwt:golden-approver", WantDigest: gd, ResignSeedHex: hex.EncodeToString(gs[:])})
	// skdesk's own port must agree with every expectation before skgate is asked
	for _, c := range cases {
		id, err := approval.Verify(c.Envelope, c.ApproverKeys, approval.Expect{PolicyDigest: c.PolicyDigest, SubjectDigest: c.SubjectDigest,
			Environment: c.Environment, Tenant: c.Tenant, Capability: c.Capability, Requester: c.Requester}, c.Now)
		if c.WantOK != (err == nil) || (c.WantOK && id != c.WantKeyID) || (!c.WantOK && !strings.Contains(err.Error(), c.WantErr)) {
			t.Fatalf("%s: skdesk port says %q %v", c.Name, id, err)
		}
	}
	if it.TreeDigest != treeDigest {
		t.Fatal("tree digest not recorded")
	}

	gobin := goBinary()
	out, err := exec.Command(gobin, "list", "-m", "-json", "github.com/domehahn/skgate").Output()
	if err != nil {
		t.Fatalf("go list skgate: %v", err)
	}
	var mod struct{ Dir, Version string }
	if err := json.Unmarshal(out, &mod); err != nil || mod.Dir == "" {
		t.Fatalf("skgate module not in the module cache (run go mod download): %s", out)
	}
	t.Logf("skgate %s from %s", mod.Version, mod.Dir)
	work := filepath.Join(t.TempDir(), "skgate")
	if err := copyTree(mod.Dir, work); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "internal", "admission", "zz_skdesk_crosscheck_test.go"), []byte(nestedTest), 0o644); err != nil {
		t.Fatal(err)
	}
	fx, _ := json.Marshal(cases)
	fixture := filepath.Join(t.TempDir(), "cases.json")
	if err := os.WriteFile(fixture, fx, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(gobin, "test", "-count=1", "-run", "^TestSkdeskCrosscheck$", "-v", "./internal/admission/")
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "SKDESK_CROSSCHECK_FIXTURE="+fixture, "GOWORK=off", "GOFLAGS=-mod=mod")
	res, err := cmd.CombinedOutput()
	t.Logf("skgate nested test:\n%s", res)
	if err != nil {
		t.Fatalf("skgate's verifier disagrees with skdesk: %v", err)
	}
	if n := strings.Count(string(res), "--- PASS: TestSkdeskCrosscheck/"); n != len(cases) {
		t.Fatalf("%d of %d cases passed in skgate", n, len(cases))
	}
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && rel != "." {
				return filepath.SkipDir
			}
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
}
