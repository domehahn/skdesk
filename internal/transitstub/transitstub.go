// Ported from skgate internal/testutil/transitstub (commit 7d8658851104c136761cad5ceec0bac0513ee938) for skdesk tests.
// Package transitstub is an in-process loopback stand-in for the two OpenBao Transit calls skgate and skdesk use (key metadata, sign). It is for tests only:
// it holds Ed25519 keys in memory and lets a test bend its answers (wrong version, bad signature, error status, wrong key type).
package transitstub

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
)

// Stub serves /v1/<mount>/keys/<name> and /v1/<mount>/sign/<name> for the keys it holds.
type Stub struct {
	*httptest.Server
	Mount string
	Token string

	mu   sync.Mutex
	keys map[string]*key
	// Misbehave, when set, is applied to every sign answer (tests of the client's refusals). It gets the honest answer and returns the one sent.
	Misbehave func(sig string) string
	// KeyType overrides the reported key type (default "ed25519").
	KeyType string
	// FailSign makes every sign request answer 500.
	FailSign atomic.Bool
	// Signs counts successful sign requests.
	Signs atomic.Int64
	// LastKeyVersion is the key_version of the last sign request.
	LastKeyVersion atomic.Int64
}

type key struct {
	versions []ed25519.PrivateKey // index 0 = version 1
}

// New starts a stub on 127.0.0.1 with mount "transit" and a random token.
func New() *Stub {
	tok := make([]byte, 16)
	_, _ = rand.Read(tok)
	s := &Stub{Mount: "transit", Token: fmt.Sprintf("%x", tok), keys: map[string]*key{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// AddKey adds a key (version 1) from priv, or a fresh one when priv is nil, and returns its public key.
func (s *Stub) AddKey(name string, priv ed25519.PrivateKey) ed25519.PublicKey {
	if priv == nil {
		_, priv, _ = ed25519.GenerateKey(rand.Reader)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[name] = &key{versions: []ed25519.PrivateKey{priv}}
	return priv.Public().(ed25519.PublicKey)
}

// Rotate adds a new version to a key and returns its public key.
func (s *Stub) Rotate(name string) ed25519.PublicKey {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[name].versions = append(s.keys[name].versions, priv)
	return priv.Public().(ed25519.PublicKey)
}

func (s *Stub) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") != s.Token {
		http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")
	if len(parts) != 3 || parts[0] != s.Mount {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	k, ok := s.keys[parts[2]]
	var versions []ed25519.PrivateKey
	if ok {
		versions = append(versions, k.versions...)
	}
	s.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case parts[1] == "keys" && r.Method == http.MethodGet:
		ks := map[string]any{}
		for i, p := range versions {
			ks[fmt.Sprint(i+1)] = map[string]any{"public_key": base64.StdEncoding.EncodeToString(p.Public().(ed25519.PublicKey)), "name": "ed25519"}
		}
		typ := s.KeyType
		if typ == "" {
			typ = "ed25519"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": typ, "keys": ks, "latest_version": len(versions)}})
	case parts[1] == "sign" && r.Method == http.MethodPost:
		if s.FailSign.Load() {
			http.Error(w, `{"errors":["internal error"]}`, http.StatusInternalServerError)
			return
		}
		var in struct {
			Input      string `json:"input"`
			KeyVersion int    `json:"key_version"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, `{"errors":["bad request"]}`, http.StatusBadRequest)
			return
		}
		msg, err := base64.StdEncoding.DecodeString(in.Input)
		if err != nil {
			http.Error(w, `{"errors":["bad input"]}`, http.StatusBadRequest)
			return
		}
		v := in.KeyVersion
		if v == 0 {
			v = len(versions)
		}
		if v < 1 || v > len(versions) {
			http.Error(w, `{"errors":["invalid key version"]}`, http.StatusBadRequest)
			return
		}
		s.LastKeyVersion.Store(int64(v))
		sig := fmt.Sprintf("vault:v%d:%s", v, base64.StdEncoding.EncodeToString(ed25519.Sign(versions[v-1], msg)))
		if s.Misbehave != nil {
			sig = s.Misbehave(sig)
		}
		s.Signs.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"signature": sig}})
	default:
		http.Error(w, `{"errors":["unsupported"]}`, http.StatusMethodNotAllowed)
	}
}
