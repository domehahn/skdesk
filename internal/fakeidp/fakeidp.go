// Package fakeidp is an in-process OpenID provider for tests: discovery, JWKS, an authorization endpoint that logs in a preselected user
// without interaction, and a token endpoint that enforces the authorization code, redirect URI, client id and PKCE S256 verifier and issues
// RS256 ID tokens. It is never linked into the skdesk binary.
package fakeidp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"time"
)

// User is an account of the fake IdP.
type User struct {
	Sub    string
	Email  string
	Name   string
	Groups []string
	ACR    string
	AMR    []string
	// AuthAge makes auth_time lie this far in the past (stale-authentication tests).
	AuthAge time.Duration
}

type grant struct {
	clientID, redirectURI, challenge, nonce string
	user                                    User
	authTime                                time.Time
}

// IdP is the fake provider.
type IdP struct {
	*httptest.Server
	ClientID string
	key      *rsa.PrivateKey

	mu      sync.Mutex
	users   map[string]User
	current string
	codes   map[string]grant
	// Now is the clock (default time.Now).
	Now func() time.Time
	// LastAuthorize is the query of the last authorization request.
	LastAuthorize url.Values
	// Tamper, when set, edits the ID token claims before signing (negative tests).
	Tamper func(map[string]any)
}

// New starts a fake IdP for clientID.
func New(clientID string) *IdP {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	i := &IdP{ClientID: clientID, key: k, users: map[string]User{}, codes: map[string]grant{}, Now: time.Now}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", i.discovery)
	mux.HandleFunc("GET /jwks", i.jwks)
	mux.HandleFunc("GET /authorize", i.authorize)
	mux.HandleFunc("POST /token", i.token)
	i.Server = httptest.NewServer(mux)
	return i
}

// Issuer is the issuer URL.
func (i *IdP) Issuer() string { return i.URL }

// AddUser registers a user.
func (i *IdP) AddUser(u User) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.users[u.Sub] = u
}

// LoginAs makes the next authorization requests log in sub.
func (i *IdP) LoginAs(sub string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.current = sub
}

func (i *IdP) discovery(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                i.URL,
		"authorization_endpoint":                i.URL + "/authorize",
		"token_endpoint":                        i.URL + "/token",
		"jwks_uri":                              i.URL + "/jwks",
		"code_challenge_methods_supported":      []string{"S256"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (i *IdP) jwks(w http.ResponseWriter, r *http.Request) {
	pub := i.key.PublicKey
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}})
}

func randTok() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (i *IdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	i.mu.Lock()
	i.LastAuthorize = q
	u, ok := i.users[i.current]
	i.mu.Unlock()
	if !ok || q.Get("response_type") != "code" || q.Get("client_id") != i.ClientID || q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") == "" || q.Get("redirect_uri") == "" {
		http.Error(w, "bad authorization request", http.StatusBadRequest)
		return
	}
	code := randTok()
	i.mu.Lock()
	i.codes[code] = grant{clientID: q.Get("client_id"), redirectURI: q.Get("redirect_uri"), challenge: q.Get("code_challenge"),
		nonce: q.Get("nonce"), user: u, authTime: i.Now().Add(-u.AuthAge)}
	i.mu.Unlock()
	ru, _ := url.Parse(q.Get("redirect_uri"))
	rq := ru.Query()
	rq.Set("code", code)
	rq.Set("state", q.Get("state"))
	ru.RawQuery = rq.Encode()
	http.Redirect(w, r, ru.String(), http.StatusFound)
}

func (i *IdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	code := r.PostForm.Get("code")
	i.mu.Lock()
	g, ok := i.codes[code]
	delete(i.codes, code)
	i.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("client_id") != g.clientID ||
		r.PostForm.Get("redirect_uri") != g.redirectURI || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
		return
	}
	now := i.Now()
	claims := map[string]any{
		"iss": i.URL, "sub": g.user.Sub, "aud": g.clientID, "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		"nonce": g.nonce, "auth_time": g.authTime.Unix(), "email": g.user.Email, "name": g.user.Name, "groups": g.user.Groups,
	}
	if g.user.ACR != "" {
		claims["acr"] = g.user.ACR
	}
	if len(g.user.AMR) > 0 {
		claims["amr"] = g.user.AMR
	}
	if i.Tamper != nil {
		i.Tamper(claims)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": randTok(), "token_type": "Bearer", "id_token": i.Sign(claims)})
}

// Sign makes an RS256 JWT with the IdP key.
func (i *IdP) Sign(claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	p, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, i.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}
