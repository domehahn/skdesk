package server_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domehahn/skdesk/internal/fakeidp"
	"github.com/domehahn/skdesk/internal/transitstub"
	"github.com/domehahn/skdesk/pkg/approval"
	"github.com/domehahn/skdesk/pkg/config"
	"github.com/domehahn/skdesk/pkg/oidc"
	"github.com/domehahn/skdesk/pkg/server"
	"github.com/domehahn/skdesk/pkg/skgateclient"
	"github.com/domehahn/skdesk/pkg/store"
	"github.com/domehahn/skdesk/pkg/ticket"
)

const svcToken = "test-service-token-of-adp"

// fakeSkgate accepts POST /api/v1/revocations like skgate: bearer token, strict JSON, 201 with the stored record.
type fakeSkgate struct {
	*httptest.Server
	mu  sync.Mutex
	got []skgateclient.Revocation
}

func newFakeSkgate(token string) *fakeSkgate {
	f := &fakeSkgate{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/revocations" || r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(401)
			return
		}
		var in skgateclient.Revocation
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			w.WriteHeader(400)
			return
		}
		f.mu.Lock()
		f.got = append(f.got, in)
		f.mu.Unlock()
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "r1", "digest": in.Digest, "environment": in.Environment, "tenant": in.Tenant,
			"revoked_by": "token:skdesk", "revoked_at": time.Now().UTC()})
	}))
	return f
}

type desk struct {
	t      *testing.T
	url    string
	idp    *fakeidp.IdP
	st     *store.Store
	gate   *fakeSkgate
	srv    *http.Server
	keyset approval.KeySet
}

var digest = func(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func newDesk(t *testing.T) *desk {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + ln.Addr().String()
	idp := fakeidp.New("skdesk")
	t.Cleanup(idp.Close)
	groups := map[string][]string{
		"alice": {"skdesk-approvers"}, "bob": {"skdesk-approvers"}, "dave": {"skdesk-approvers"}, "nomfa": {"skdesk-approvers"},
		"stale": {"skdesk-approvers"}, "vic": {"skdesk-viewers"}, "root": {"skdesk-admins"}, "nobody": {"other"},
	}
	for sub, g := range groups {
		u := fakeidp.User{Sub: sub, Email: sub + "@example.com", Name: strings.ToUpper(sub[:1]) + sub[1:], Groups: g, ACR: "phr", AMR: []string{"pwd", "otp"}}
		switch sub {
		case "nomfa":
			u.ACR, u.AMR = "pwd", []string{"pwd"}
		case "stale":
			u.AuthAge = time.Hour
		}
		idp.AddUser(u)
	}
	transit := transitstub.New()
	t.Cleanup(transit.Close)
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "transit.token")
	_ = os.WriteFile(tokFile, []byte(transit.Token), 0o600)
	gateTok := "skgate-admin-token"
	gate := newFakeSkgate(gateTok)
	t.Cleanup(gate.Close)
	gateTokFile := filepath.Join(dir, "skgate.token")
	_ = os.WriteFile(gateTokFile, []byte(gateTok), 0o600)
	tp := true
	cfg := &config.Config{Mode: "development", PublicURL: base, Database: filepath.Join(dir, "skdesk.db"), InsecureCookies: true,
		OIDC:     config.OIDC{Issuer: idp.Issuer(), ClientID: "skdesk", RequiredACR: []string{"phr"}, MFAAMR: []string{"otp", "hwk"}},
		Roles:    map[string][]string{"approver": {"skdesk-approvers"}, "viewer": {"skdesk-viewers"}, "admin": {"skdesk-admins"}},
		Approval: config.ApprovalPolicy{TwoPersonRule: &tp},
		Transit:  &config.Transit{Addr: transit.URL, TokenFile: tokFile},
		Skgate:   &config.Skgate{URL: gate.URL, TokenFile: gateTokFile}}
	for _, sub := range []string{"alice", "bob", "dave", "nomfa", "stale"} {
		transit.AddKey("skdesk-"+sub, nil)
		cfg.Approvers = append(cfg.Approvers, config.Approver{Subject: sub, TransitKey: "skdesk-" + sub, Environments: []string{"production", "staging"},
			Tenants: []string{"acme"}})
	}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	keys, err := ticket.LoadApprovers(cfg)
	if err != nil {
		t.Fatal(err)
	}
	gtok, _ := config.ReadSecretFile(gateTokFile)
	rev, err := skgateclient.New(cfg.Skgate.URL, gtok, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := ticket.NewService(st, ticket.Options{MaxAuthAge: cfg.MaxAuthAge(), TTL: cfg.TTL(), RequiredApprovals: cfg.RequiredApprovals,
		Approvers: keys, Revoker: rev})
	if err != nil {
		t.Fatal(err)
	}
	prov, err := oidc.Discover(context.Background(), oidc.Config{Issuer: cfg.OIDC.Issuer, ClientID: cfg.OIDC.ClientID, RedirectURL: base + "/auth/callback",
		Scopes: cfg.OIDC.Scopes, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(svcToken))
	srvh, err := server.New(cfg, svc, st, prov, []server.ServiceToken{{SHA256: hex.EncodeToString(sum[:]), Subject: "svc:adp",
		Roles: []string{config.RoleRequester, config.RoleViewer}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: srvh.Routes()}
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() { hs.Close() })
	return &desk{t: t, url: base, idp: idp, st: st, gate: gate, srv: hs, keyset: svc.KeySet()}
}

type browser struct {
	t *testing.T
	c *http.Client
	d *desk
}

func (d *desk) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: d.t, d: d, c: &http.Client{Jar: jar, Timeout: 10 * time.Second}}
}

// login runs the full authorization-code + PKCE flow through the fake IdP.
func (b *browser) login(sub, returnTo string) *http.Response {
	b.t.Helper()
	b.d.idp.LoginAs(sub)
	resp, err := b.c.Get(b.d.url + "/login?return_to=" + url.QueryEscape(returnTo))
	if err != nil {
		b.t.Fatal(err)
	}
	return resp
}

func (b *browser) get(path string) (int, string) {
	b.t.Helper()
	resp, err := b.c.Get(b.d.url + path)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func (b *browser) postForm(path string, v url.Values, hdr map[string]string) (int, string) {
	b.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, b.d.url+path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, x := range hdr {
		req.Header.Set(k, x)
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

var csrfRE = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

func (b *browser) csrf(path string) string {
	b.t.Helper()
	code, body := b.get(path)
	m := csrfRE.FindStringSubmatch(body)
	if code != 200 || m == nil {
		b.t.Fatalf("no CSRF token on %s (%d)", path, code)
	}
	return m[1]
}

func (d *desk) api(method, path, token string, body any) (int, map[string]any) {
	d.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, d.url+path, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		d.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	raw, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func (d *desk) intake(env string, mod ...func(map[string]any)) string {
	d.t.Helper()
	req := map[string]any{"subject_digest": digest("a"), "tree_digest": digest("b"), "artifact_name": "acme/deployer", "artifact_version": "1.0.0",
		"environment": env, "tenant": "acme", "policy_digest": digest("c"), "capability": approval.ReviewCapability, "author": "dave",
		"publisher": "erin", "skgate_requester": "jwt:adp-ci", "reason": "skil verdict REVIEW"}
	for _, m := range mod {
		m(req)
	}
	code, out := d.api("POST", "/api/v1/reviews", svcToken, req)
	if code != 201 {
		d.t.Fatalf("intake: %d %v", code, out)
	}
	return out["id"].(string)
}

func (d *desk) item(id string) store.Item {
	d.t.Helper()
	code, out := d.api("GET", "/api/v1/reviews/"+id, svcToken, nil)
	if code != 200 {
		d.t.Fatalf("get item: %d", code)
	}
	b, _ := json.Marshal(out["item"])
	var it store.Item
	_ = json.Unmarshal(b, &it)
	return it
}

func TestEndToEndTwoPersonApprovalAndRevocation(t *testing.T) {
	d := newDesk(t)
	id := d.intake("production")

	alice := d.browser()
	if resp := alice.login("alice", "/reviews/"+id); resp.StatusCode != 200 || !strings.HasSuffix(resp.Request.URL.Path, "/reviews/"+id) {
		t.Fatalf("login landed on %s (%d)", resp.Request.URL, resp.StatusCode)
	}
	q := d.idp.LastAuthorize
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" || q.Get("max_age") != "900" {
		t.Fatalf("authorization request %v", q)
	}
	tok := alice.csrf("/reviews/" + id)
	if code, body := alice.postForm("/reviews/"+id+"/approve", url.Values{"csrf_token": {tok}, "comment": {"ok"}}, nil); code != 200 ||
		!strings.Contains(body, "PENDING") {
		t.Fatalf("first approval: %d", code)
	}
	if it := d.item(id); it.Status != store.StatusPending {
		t.Fatalf("one approver released the item: %s", it.Status)
	}
	if code, _ := d.api("GET", "/api/v1/reviews/"+id+"/approval", svcToken, nil); code != 404 {
		t.Fatalf("approval retrievable after one approver: %d", code)
	}

	bob := d.browser()
	bob.login("bob", "/")
	btok := bob.csrf("/reviews/" + id)
	// the JSON API path, with the CSRF header
	req, _ := http.NewRequest("POST", d.url+"/api/v1/reviews/"+id+"/approve", strings.NewReader(`{"comment":"second pair of eyes"}`))
	req.Header.Set("X-CSRF-Token", btok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := bob.c.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("second approval: %v %d", err, resp.StatusCode)
	}
	resp.Body.Close()
	if it := d.item(id); it.Status != store.StatusApproved {
		t.Fatalf("item %s", it.Status)
	}

	// the requester fetches the envelope and verifies it against the published key set, exactly as skgate would
	code, out := d.api("GET", "/api/v1/reviews/"+id+"/approval", svcToken, nil)
	if code != 200 {
		t.Fatalf("approval: %d", code)
	}
	b, _ := json.Marshal(out["envelope"])
	env, err := approval.UnmarshalEnvelope(b)
	if err != nil || len(env.Signatures) != 2 {
		t.Fatalf("envelope %s", b)
	}
	code, ksOut := d.api("GET", "/api/v1/keyset", "", nil)
	kb, _ := json.Marshal(ksOut)
	var ks approval.KeySet
	_ = json.Unmarshal(kb, &ks)
	if code != 200 || len(ks.ApproverKeys) != 5 {
		t.Fatalf("keyset %d %s", code, kb)
	}
	kid, err := approval.Verify(env, ks.ApproverKeys, approval.Expect{PolicyDigest: digest("c"), SubjectDigest: digest("a"), Environment: "production",
		Tenant: "acme", Capability: approval.ReviewCapability, Requester: "jwt:adp-ci"}, time.Now())
	if err != nil || kid != "jwt:alice" {
		t.Fatalf("verify: %v %s", err, kid)
	}

	// revocation by an admin with a fresh MFA login, through the UI form
	root := d.browser()
	root.login("root", "/")
	rtok := root.csrf("/reviews/" + id)
	aid := out["approval_id"].(string)
	if code, _ := root.postForm("/approvals/"+aid+"/revoke", url.Values{"csrf_token": {rtok}, "reason": {"approver laptop stolen"}}, nil); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	if len(d.gate.got) != 1 || d.gate.got[0].Digest != out["revocation_id"] || !strings.HasPrefix(d.gate.got[0].Digest, "approval:sha256:") {
		t.Fatalf("skgate saw %+v", d.gate.got)
	}
	if it := d.item(id); it.Status != store.StatusRevoked {
		t.Fatalf("item %s", it.Status)
	}
	// audit page for the admin shows a verifying chain
	if code, body := root.get("/audit"); code != 200 || !strings.Contains(body, "Hash chain verifies") || !strings.Contains(body, "approval.revoked") {
		t.Fatalf("audit page %d", code)
	}
	if code, _ := alice.get("/audit"); code != 403 {
		t.Fatalf("audit page for a non-admin: %d", code)
	}
}

func TestUnauthenticatedRefused(t *testing.T) {
	d := newDesk(t)
	id := d.intake("staging")
	anon := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, _ := anon.Get(d.url + "/")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/login") {
		t.Fatalf("dashboard without login: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	for _, c := range []struct{ method, path, token string }{
		{"GET", "/api/v1/reviews", ""},
		{"GET", "/api/v1/reviews", "wrong-token"},
		{"POST", "/api/v1/reviews/" + id + "/approve", ""},
		{"POST", "/reviews/" + id + "/approve", ""},
		{"POST", "/api/v1/approvals/x/revoke", ""},
		{"POST", "/api/v1/reviews", ""},
	} {
		code, _ := d.api(c.method, c.path, c.token, map[string]any{})
		if code != 401 {
			t.Errorf("%s %s (token %q): %d, want 401", c.method, c.path, c.token, code)
		}
	}
	if it := d.item(id); it.Status != store.StatusPending {
		t.Fatal("state changed")
	}
	// the service token reads and creates, but never approves
	if code, out := d.api("POST", "/api/v1/reviews/"+id+"/approve", svcToken, map[string]any{}); code != 403 {
		t.Fatalf("service approval: %d %v", code, out)
	}
}

func TestCSRFAndNoStateChangeByGET(t *testing.T) {
	d := newDesk(t)
	id := d.intake("staging")
	alice := d.browser()
	alice.login("alice", "/")
	tok := alice.csrf("/reviews/" + id)
	cases := []struct {
		name string
		form url.Values
		hdr  map[string]string
	}{
		{"no token", url.Values{}, nil},
		{"wrong token", url.Values{"csrf_token": {"x" + tok}}, nil},
		{"cross origin", url.Values{"csrf_token": {tok}}, map[string]string{"Origin": "https://evil.example"}},
		{"cross site", url.Values{"csrf_token": {tok}}, map[string]string{"Sec-Fetch-Site": "cross-site"}},
	}
	for _, c := range cases {
		if code, _ := alice.postForm("/reviews/"+id+"/approve", c.form, c.hdr); code != 403 {
			t.Errorf("%s: %d, want 403", c.name, code)
		}
	}
	// GET on state-changing routes is not routed to the handler
	for _, p := range []string{"/reviews/" + id + "/approve", "/reviews/" + id + "/reject", "/api/v1/reviews/" + id + "/approve", "/logout"} {
		if code, _ := alice.get(p); code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: %d, want 405", p, code)
		}
	}
	if it := d.item(id); it.Status != store.StatusPending {
		t.Fatalf("state changed by a refused request: %s", it.Status)
	}
	// the same request with the token works
	if code, _ := alice.postForm("/reviews/"+id+"/approve", url.Values{"csrf_token": {tok}}, map[string]string{"Origin": d.url}); code != 200 {
		t.Fatalf("approve with CSRF token: %d", code)
	}
	if it := d.item(id); it.Status != store.StatusApproved {
		t.Fatalf("item %s", it.Status)
	}
	// logout is a POST with CSRF and ends the session
	nr := &http.Client{Jar: alice.c.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	lreq, _ := http.NewRequest("POST", d.url+"/logout", strings.NewReader(url.Values{"csrf_token": {tok}}.Encode()))
	lreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if resp, err := nr.Do(lreq); err != nil || resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout: %v", err)
	}
	resp, _ := nr.Get(d.url + "/")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("session survived logout: %d", resp.StatusCode)
	}
}

func TestStepUpAndRoles(t *testing.T) {
	d := newDesk(t)
	id := d.intake("staging")
	for _, c := range []struct {
		user string
		want string
	}{
		{"nomfa", "multi-factor"},
		{"stale", "older than"},
		{"vic", "role approver required"},
		{"dave", "author cannot approve"},
	} {
		b := d.browser()
		b.login(c.user, "/")
		tok := b.csrf("/reviews/" + id)
		code, body := b.postForm("/reviews/"+id+"/approve", url.Values{"csrf_token": {tok}}, nil)
		if code != 403 || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d, want 403 %q", c.user, code, c.want)
		}
	}
	if it := d.item(id); it.Status != store.StatusPending {
		t.Fatalf("state changed: %s", it.Status)
	}
	// re-authentication asks the IdP for a fresh login
	b := d.browser()
	b.login("stale", "/")
	b.get("/login?reauth=1&return_to=/reviews/" + id)
	if q := d.idp.LastAuthorize; q.Get("max_age") != "0" || q.Get("prompt") != "login" {
		t.Fatalf("re-authentication request %v", q)
	}
	// an account without a skdesk role cannot log in
	n := d.browser()
	if resp := n.login("nobody", "/"); resp.StatusCode != 403 {
		t.Fatalf("login without role: %d", resp.StatusCode)
	}
}

func TestLoginRejectsBadTokens(t *testing.T) {
	for name, tamper := range map[string]func(map[string]any){
		"nonce":     func(c map[string]any) { c["nonce"] = "other" },
		"audience":  func(c map[string]any) { c["aud"] = "another-client" },
		"issuer":    func(c map[string]any) { c["iss"] = "https://evil.example" },
		"expired":   func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"auth_time": func(c map[string]any) { delete(c, "auth_time") },
	} {
		t.Run(name, func(t *testing.T) {
			d := newDesk(t)
			d.idp.Tamper = tamper
			b := d.browser()
			if resp := b.login("alice", "/"); resp.StatusCode != 401 {
				t.Fatalf("login with a bad ID token: %d", resp.StatusCode)
			}
			nr := &http.Client{Jar: b.c.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			resp, _ := nr.Get(d.url + "/")
			if resp.StatusCode != http.StatusSeeOther {
				t.Fatal("a session was created")
			}
		})
	}
}

func TestCallbackStateBinding(t *testing.T) {
	d := newDesk(t)
	// a callback with a state the browser never started (login CSRF) is refused
	b := d.browser()
	if code, _ := b.get("/auth/callback?code=x&state=forged"); code != 400 {
		t.Fatalf("forged callback: %d", code)
	}
}

func TestOutputEscaped(t *testing.T) {
	d := newDesk(t)
	d.intake("staging", func(m map[string]any) { m["artifact_name"] = `<script>alert(1)</script>` })
	b := d.browser()
	b.login("vic", "/")
	code, body := b.get("/")
	if code != 200 || strings.Contains(body, "<script>alert") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatalf("dashboard not escaped (%d)", code)
	}
}

func TestServiceTokenRoles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tokens.json")
	_ = os.WriteFile(p, []byte(`[{"sha256":"`+strings.Repeat("a", 64)+`","subject":"svc:x","roles":["approver"]}]`), 0o600)
	if _, err := server.LoadServiceTokens(p); err == nil {
		t.Fatal("a service token with the approver role was accepted")
	}
	p = filepath.Join(dir, "tokens-public.json")
	_ = os.WriteFile(p, []byte(`[{"sha256":"`+strings.Repeat("a", 64)+`","subject":"svc:x","roles":["requester"]}]`), 0o644)
	_ = os.Chmod(p, 0o644)
	if _, err := server.LoadServiceTokens(p); err == nil {
		t.Fatal("a world-readable token file was accepted")
	}
}
