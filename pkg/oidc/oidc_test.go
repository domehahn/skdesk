package oidc_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skdesk/internal/fakeidp"
	"github.com/domehahn/skdesk/pkg/oidc"
)

func provider(t *testing.T, idp *fakeidp.IdP) *oidc.Provider {
	t.Helper()
	p, err := oidc.Discover(context.Background(), oidc.Config{Issuer: idp.Issuer(), ClientID: "skdesk", RedirectURL: "http://127.0.0.1/cb",
		Scopes: []string{"openid"}, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func claims(idp *fakeidp.IdP) map[string]any {
	now := time.Now()
	return map[string]any{"iss": idp.Issuer(), "sub": "alice", "aud": "skdesk", "exp": now.Add(time.Minute).Unix(), "iat": now.Unix(),
		"nonce": "n1", "auth_time": now.Unix(), "groups": []string{"g"}, "acr": "mfa", "amr": []string{"pwd", "otp"}}
}

func TestVerifyIDToken(t *testing.T) {
	idp := fakeidp.New("skdesk")
	defer idp.Close()
	p := provider(t, idp)
	c, err := p.VerifyIDToken(context.Background(), idp.Sign(claims(idp)), "n1")
	if err != nil || c.Subject != "alice" || c.ACR != "mfa" || len(c.AMR) != 2 || len(c.Groups) != 1 || c.AuthTime.IsZero() {
		t.Fatalf("%+v %v", c, err)
	}
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	good := idp.Sign(claims(idp))
	parts := strings.Split(good, ".")
	for name, tok := range map[string]string{
		"alg none":        enc(map[string]string{"alg": "none", "kid": "k1"}) + "." + parts[1] + ".",
		"alg HS256":       enc(map[string]string{"alg": "HS256", "kid": "k1"}) + "." + parts[1] + "." + parts[2],
		"unknown kid":     enc(map[string]string{"alg": "RS256", "kid": "k9"}) + "." + parts[1] + "." + parts[2],
		"payload swap":    parts[0] + "." + enc(map[string]any{"iss": idp.Issuer(), "sub": "root", "aud": "skdesk"}) + "." + parts[2],
		"multi-aud azp":   idp.Sign(func() map[string]any { m := claims(idp); m["aud"] = []string{"skdesk", "other"}; return m }()),
		"future iat":      idp.Sign(func() map[string]any { m := claims(idp); m["iat"] = time.Now().Add(time.Hour).Unix(); return m }()),
		"no sub":          idp.Sign(func() map[string]any { m := claims(idp); delete(m, "sub"); return m }()),
		"future authtime": idp.Sign(func() map[string]any { m := claims(idp); m["auth_time"] = time.Now().Add(time.Hour).Unix(); return m }()),
	} {
		if _, err := p.VerifyIDToken(context.Background(), tok, "n1"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := p.VerifyIDToken(context.Background(), good, ""); err == nil {
		t.Error("empty expected nonce accepted")
	}
}

func TestDiscoveryRefusals(t *testing.T) {
	var issuer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": "https://a/authorize",
			"token_endpoint": "https://a/token", "jwks_uri": "https://a/jwks"})
	}))
	defer srv.Close()
	issuer = "https://evil.example"
	if _, err := oidc.Discover(context.Background(), oidc.Config{Issuer: srv.URL, ClientID: "c", RedirectURL: "http://127.0.0.1/cb", AllowLoopbackHTTP: true}); err == nil {
		t.Fatal("issuer mismatch accepted")
	}
	if _, err := oidc.Discover(context.Background(), oidc.Config{Issuer: srv.URL, ClientID: "c", RedirectURL: "http://127.0.0.1/cb"}); err == nil {
		t.Fatal("plain http issuer accepted without AllowLoopbackHTTP")
	}
}

func TestPKCE(t *testing.T) {
	// RFC 7636 appendix B
	if got := oidc.CodeChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatal(got)
	}
}
