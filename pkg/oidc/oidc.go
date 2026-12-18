// Package oidc is a small, generic OpenID Connect relying party: discovery, authorization code flow with PKCE (S256), and strict ID token
// verification (signature by a key of the issuer's JWKS, iss, aud/azp, exp/iat/nbf, nonce, auth_time). It speaks to any compliant IdP
// (Keycloak, Entra ID, Okta, Dex, Zitadel, ...); it has no provider-specific code.
package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config of the relying party.
type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string // optional: public client with PKCE only when empty
	RedirectURL  string
	Scopes       []string
	GroupsClaim  string
	HTTPClient   *http.Client
	// AllowLoopbackHTTP permits plain-http endpoints on a loopback address (development and tests only).
	AllowLoopbackHTTP bool
}

// Provider is a discovered OpenID provider.
type Provider struct {
	cfg      Config
	client   *http.Client
	authURL  string
	tokenURL string
	jwksURL  string

	mu        sync.Mutex
	keys      map[string]crypto.PublicKey
	lastFetch time.Time
	now       func() time.Time
}

// Claims are the verified claims skdesk uses.
type Claims struct {
	Subject           string
	Issuer            string
	Email             string
	Name              string
	PreferredUsername string
	Groups            []string
	AuthTime          time.Time
	ACR               string
	AMR               []string
	IssuedAt          time.Time
	Expiry            time.Time
}

const maxBody = 1 << 20

// Discover fetches {issuer}/.well-known/openid-configuration and checks it.
func Discover(ctx context.Context, cfg Config) (*Provider, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.RedirectURL == "" {
		return nil, errors.New("oidc: issuer, client id and redirect URL are required")
	}
	if err := checkURL(cfg.Issuer, cfg.AllowLoopbackHTTP); err != nil {
		return nil, fmt.Errorf("oidc: issuer: %w", err)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	cc := *client
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	p := &Provider{cfg: cfg, client: &cc, keys: map[string]crypto.PublicKey{}, now: time.Now}
	var doc struct {
		Issuer                string   `json:"issuer"`
		AuthorizationEndpoint string   `json:"authorization_endpoint"`
		TokenEndpoint         string   `json:"token_endpoint"`
		JWKSURI               string   `json:"jwks_uri"`
		CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
	}
	if err := p.getJSON(ctx, strings.TrimRight(cfg.Issuer, "/")+"/.well-known/openid-configuration", &doc); err != nil {
		return nil, err
	}
	if doc.Issuer != cfg.Issuer {
		return nil, fmt.Errorf("oidc: discovery issuer %q does not equal the configured issuer %q", doc.Issuer, cfg.Issuer)
	}
	for _, u := range []string{doc.AuthorizationEndpoint, doc.TokenEndpoint, doc.JWKSURI} {
		if err := checkURL(u, cfg.AllowLoopbackHTTP); err != nil {
			return nil, fmt.Errorf("oidc: discovery endpoint: %w", err)
		}
	}
	if len(doc.CodeChallengeMethods) > 0 && !contains(doc.CodeChallengeMethods, "S256") {
		return nil, errors.New("oidc: the provider does not support PKCE S256")
	}
	p.authURL, p.tokenURL, p.jwksURL = doc.AuthorizationEndpoint, doc.TokenEndpoint, doc.JWKSURI
	if err := p.refreshKeys(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

// SetClock replaces the clock (tests).
func (p *Provider) SetClock(now func() time.Time) { p.now = now }

func checkURL(raw string, allowLoopbackHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q is not an absolute URL", raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && allowLoopbackHTTP {
		h := u.Hostname()
		if ip := net.ParseIP(h); h == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return fmt.Errorf("%q must be https", raw)
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func (p *Provider) getJSON(ctx context.Context, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("oidc: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("oidc: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oidc: %s answered %s", u, resp.Status)
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("oidc: malformed answer from %s", u)
	}
	return nil
}

// RandomToken returns n random bytes, base64url without padding.
func RandomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// CodeChallenge is the PKCE S256 challenge of a verifier.
func CodeChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// AuthRequest are the per-login parameters.
type AuthRequest struct {
	State, Nonce, CodeVerifier string
	// MaxAge, when >= 0, is sent as max_age (0 forces a fresh authentication). Prompt is sent when non-empty ("login").
	MaxAge    int
	Prompt    string
	ACRValues string
}

// AuthCodeURL is the authorization endpoint URL for one login.
func (p *Provider) AuthCodeURL(r AuthRequest) string {
	v := url.Values{}
	v.Set("response_type", "code")
	v.Set("client_id", p.cfg.ClientID)
	v.Set("redirect_uri", p.cfg.RedirectURL)
	v.Set("scope", strings.Join(p.cfg.Scopes, " "))
	v.Set("state", r.State)
	v.Set("nonce", r.Nonce)
	v.Set("code_challenge", CodeChallenge(r.CodeVerifier))
	v.Set("code_challenge_method", "S256")
	if r.MaxAge >= 0 {
		v.Set("max_age", fmt.Sprint(r.MaxAge))
	}
	if r.Prompt != "" {
		v.Set("prompt", r.Prompt)
	}
	if r.ACRValues != "" {
		v.Set("acr_values", r.ACRValues)
	}
	sep := "?"
	if strings.Contains(p.authURL, "?") {
		sep = "&"
	}
	return p.authURL + sep + v.Encode()
}

// Exchange redeems an authorization code (with the PKCE verifier) and verifies the ID token against nonce.
func (p *Provider) Exchange(ctx context.Context, code, verifier, nonce string) (Claims, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", p.cfg.RedirectURL)
	form.Set("code_verifier", verifier)
	form.Set("client_id", p.cfg.ClientID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return Claims{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if p.cfg.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(p.cfg.ClientID), url.QueryEscape(p.cfg.ClientSecret))
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return Claims{}, fmt.Errorf("oidc: token endpoint: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return Claims{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return Claims{}, fmt.Errorf("oidc: token endpoint answered %s", resp.Status)
	}
	var tok struct {
		IDToken   string `json:"id_token"`
		TokenType string `json:"token_type"`
	}
	if err := json.Unmarshal(b, &tok); err != nil || tok.IDToken == "" {
		return Claims{}, errors.New("oidc: the token answer carries no id_token")
	}
	return p.VerifyIDToken(ctx, tok.IDToken, nonce)
}

const clockSkew = 60 * time.Second

// VerifyIDToken verifies a compact JWS ID token: alg RS256/ES256 only (never "none", never HMAC), key from the issuer's JWKS by kid, then iss,
// aud (and azp when there are several audiences), exp, iat, nbf, nonce, and the presence of auth_time.
func (p *Provider) VerifyIDToken(ctx context.Context, raw, nonce string) (Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Claims{}, errors.New("oidc: malformed ID token")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, errors.New("oidc: malformed ID token header")
	}
	var hdr struct {
		Alg  string   `json:"alg"`
		Kid  string   `json:"kid"`
		Crit []string `json:"crit"`
	}
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return Claims{}, errors.New("oidc: malformed ID token header")
	}
	if len(hdr.Crit) > 0 {
		return Claims{}, errors.New("oidc: unsupported critical header")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, errors.New("oidc: malformed ID token signature")
	}
	key, err := p.key(ctx, hdr.Kid)
	if err != nil {
		return Claims{}, err
	}
	signed := []byte(parts[0] + "." + parts[1])
	h := sha256.Sum256(signed)
	switch hdr.Alg {
	case "RS256":
		pk, ok := key.(*rsa.PublicKey)
		if !ok || pk.N.BitLen() < 2048 || rsa.VerifyPKCS1v15(pk, crypto.SHA256, h[:], sig) != nil {
			return Claims{}, errors.New("oidc: ID token signature does not verify")
		}
	case "ES256":
		pk, ok := key.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return Claims{}, errors.New("oidc: ID token signature does not verify")
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pk, h[:], r, s) {
			return Claims{}, errors.New("oidc: ID token signature does not verify")
		}
	default:
		return Claims{}, fmt.Errorf("oidc: ID token algorithm %q is not accepted", hdr.Alg)
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, errors.New("oidc: malformed ID token payload")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(pb, &m); err != nil {
		return Claims{}, errors.New("oidc: malformed ID token payload")
	}
	str := func(k string) string {
		var s string
		_ = json.Unmarshal(m[k], &s)
		return s
	}
	num := func(k string) (time.Time, bool) {
		raw, ok := m[k]
		if !ok {
			return time.Time{}, false
		}
		var f float64
		if json.Unmarshal(raw, &f) != nil {
			return time.Time{}, false
		}
		return time.Unix(int64(f), 0).UTC(), true
	}
	strs := func(k string) []string {
		raw, ok := m[k]
		if !ok {
			return nil
		}
		var l []string
		if json.Unmarshal(raw, &l) == nil {
			return l
		}
		var s string
		if json.Unmarshal(raw, &s) == nil && s != "" {
			return []string{s}
		}
		return nil
	}
	now := p.now()
	c := Claims{Subject: str("sub"), Issuer: str("iss"), Email: str("email"), Name: str("name"), PreferredUsername: str("preferred_username"),
		ACR: str("acr"), AMR: strs("amr")}
	groupsClaim := p.cfg.GroupsClaim
	if groupsClaim == "" {
		groupsClaim = "groups"
	}
	c.Groups = strs(groupsClaim)
	aud := strs("aud")
	exp, okExp := num("exp")
	iat, okIat := num("iat")
	authTime, okAuth := num("auth_time")
	switch {
	case c.Issuer != p.cfg.Issuer:
		return Claims{}, errors.New("oidc: ID token issuer mismatch")
	case c.Subject == "":
		return Claims{}, errors.New("oidc: ID token has no subject")
	case !contains(aud, p.cfg.ClientID):
		return Claims{}, errors.New("oidc: ID token audience mismatch")
	case len(aud) > 1 && str("azp") != p.cfg.ClientID:
		return Claims{}, errors.New("oidc: ID token azp mismatch")
	case !okExp || !now.Before(exp.Add(clockSkew)):
		return Claims{}, errors.New("oidc: ID token expired")
	case !okIat || iat.After(now.Add(clockSkew)):
		return Claims{}, errors.New("oidc: ID token iat invalid")
	case nonce == "" || subtle.ConstantTimeCompare([]byte(str("nonce")), []byte(nonce)) != 1:
		return Claims{}, errors.New("oidc: ID token nonce mismatch")
	case !okAuth || authTime.After(now.Add(clockSkew)):
		return Claims{}, errors.New("oidc: ID token has no valid auth_time")
	}
	if nbf, ok := num("nbf"); ok && nbf.After(now.Add(clockSkew)) {
		return Claims{}, errors.New("oidc: ID token not yet valid")
	}
	c.AuthTime, c.IssuedAt, c.Expiry = authTime, iat, exp
	return c, nil
}

func (p *Provider) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	p.mu.Lock()
	k, ok := p.keys[kid]
	stale := p.now().Sub(p.lastFetch) > 30*time.Second
	p.mu.Unlock()
	if ok {
		return k, nil
	}
	if stale {
		if err := p.refreshKeys(ctx); err != nil {
			return nil, err
		}
		p.mu.Lock()
		k, ok = p.keys[kid]
		p.mu.Unlock()
		if ok {
			return k, nil
		}
	}
	return nil, errors.New("oidc: the ID token is signed by an unknown key")
}

func (p *Provider) refreshKeys(ctx context.Context) error {
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := p.getJSON(ctx, p.jwksURL, &set); err != nil {
		return err
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "RSA":
			n, err1 := base64.RawURLEncoding.DecodeString(k.N)
			e, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 != nil || err2 != nil || len(e) > 4 {
				continue
			}
			keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		case "EC":
			if k.Crv != "P-256" {
				continue
			}
			x, err1 := base64.RawURLEncoding.DecodeString(k.X)
			y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if err1 != nil || err2 != nil {
				continue
			}
			pk := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
			if !pk.Curve.IsOnCurve(pk.X, pk.Y) {
				continue
			}
			keys[k.Kid] = pk
		}
	}
	if len(keys) == 0 {
		return errors.New("oidc: the provider's JWKS holds no usable signing key")
	}
	p.mu.Lock()
	p.keys, p.lastFetch = keys, p.now()
	p.mu.Unlock()
	return nil
}
