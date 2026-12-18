package signer_test

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skdesk/internal/transitstub"
	"github.com/domehahn/skdesk/pkg/signer"
)

func TestTransitSigner(t *testing.T) {
	s := transitstub.New()
	defer s.Close()
	pub := s.AddKey("skdesk-alice", nil)
	ts, err := signer.NewTransitSigner(signer.TransitConfig{Addr: s.URL, Key: "skdesk-alice", Token: s.Token, KeyID: "jwt:alice"})
	if err != nil {
		t.Fatal(err)
	}
	if !ts.Public().Equal(pub) || ts.KeyID() != "jwt:alice" || ts.Custody() != signer.CustodyTransit || ts.Version() != 1 {
		t.Fatal("metadata")
	}
	msg := signer.PAE("application/vnd.skgate.approval.v1+json", []byte("{}"))
	sig, err := ts.SignMessage(msg)
	if err != nil || !ed25519.Verify(pub, msg, sig) {
		t.Fatalf("sign: %v", err)
	}
	if s.LastKeyVersion.Load() != 1 {
		t.Fatal("key version not pinned in the request")
	}
	// rotation after start: the signer keeps the pinned version and refuses an answer made with another
	s.Rotate("skdesk-alice")
	s.Misbehave = func(sig string) string { return strings.Replace(sig, "vault:v1:", "vault:v2:", 1) }
	if _, err := ts.SignMessage(msg); err == nil {
		t.Fatal("an answer for another key version was accepted")
	}
	s.Misbehave = func(sig string) string { return sig[:len(sig)-8] + "AAAAAAA=" }
	if _, err := ts.SignMessage(msg); err == nil {
		t.Fatal("a signature that does not verify was accepted")
	}
	s.Misbehave = nil
	s.FailSign.Store(true)
	if _, err := ts.SignMessage(msg); err == nil {
		t.Fatal("a 500 was accepted")
	}
}

func TestTransitSignerRefusals(t *testing.T) {
	s := transitstub.New()
	defer s.Close()
	s.AddKey("k", nil)
	for name, c := range map[string]signer.TransitConfig{
		"plain http to a remote host": {Addr: "http://openbao.example:8200", Key: "k", Token: s.Token, KeyID: "jwt:a"},
		"credentials in the URL":      {Addr: strings.Replace(s.URL, "http://", "http://u:p@", 1), Key: "k", Token: s.Token, KeyID: "jwt:a"},
		"no token":                    {Addr: s.URL, Key: "k", KeyID: "jwt:a"},
		"wrong token":                 {Addr: s.URL, Key: "k", Token: "nope", KeyID: "jwt:a"},
		"path in key name":            {Addr: s.URL, Key: "../k", Token: s.Token, KeyID: "jwt:a"},
		"unknown key":                 {Addr: s.URL, Key: "other", Token: s.Token, KeyID: "jwt:a"},
		"no key id":                   {Addr: s.URL, Key: "k", Token: s.Token},
	} {
		if _, err := signer.NewTransitSigner(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	s.KeyType = "rsa-2048"
	if _, err := signer.NewTransitSigner(signer.TransitConfig{Addr: s.URL, Key: "k", Token: s.Token, KeyID: "jwt:a"}); err == nil {
		t.Error("a non-ed25519 key was accepted")
	}
}

func TestFileSignerRefusals(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	if _, err := signer.WriteKeyFile(p); err != nil {
		t.Fatal(err)
	}
	if _, err := signer.WriteKeyFile(p); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
	if _, err := signer.NewFileSigner(p, "jwt:a", true); err != signer.ErrFileKeyInProduction {
		t.Fatalf("production: %v", err)
	}
	_ = os.Chmod(p, 0o644)
	if _, err := signer.NewFileSigner(p, "jwt:a", false); err == nil {
		t.Fatal("a world-readable key file was accepted")
	}
}
