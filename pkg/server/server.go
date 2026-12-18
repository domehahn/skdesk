// Package server is skdesk's HTTP interface: the OIDC login, the review UI and the JSON API.
//
// Security properties:
//   - every route except /healthz, /static/ and the published approver key set requires an authenticated caller (an OIDC session or, for intake
//     and reads only, a service bearer token);
//   - no GET changes review state; every state-changing request is a POST, and one made with a session cookie must carry the session's CSRF token
//     (form field csrf_token or header X-CSRF-Token) and must not come from another origin (Origin / Sec-Fetch-Site);
//   - approving and revoking need the approver (or admin) role from IdP groups, a multi-factor login and a fresh auth_time (ticket.Service).
package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/domehahn/skdesk/pkg/approval"
	"github.com/domehahn/skdesk/pkg/config"
	"github.com/domehahn/skdesk/pkg/oidc"
	"github.com/domehahn/skdesk/pkg/store"
	"github.com/domehahn/skdesk/pkg/ticket"
)

//go:embed templates/*.html static/*
var assets embed.FS

// ServiceToken is one machine credential (stored as the sha256 of the token).
type ServiceToken struct {
	SHA256  string   `json:"sha256"`
	Subject string   `json:"subject"`
	Roles   []string `json:"roles"`
}

// LoadServiceTokens reads the service token file. Services may hold only the requester and viewer roles.
func LoadServiceTokens(path string) ([]ServiceToken, error) {
	if path == "" {
		return nil, nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("service token file %s is readable by group or others", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []ServiceToken
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("service token file: %w", err)
	}
	for _, t := range out {
		if len(t.SHA256) != 64 || t.Subject == "" || !strings.HasPrefix(t.Subject, "svc:") {
			return nil, errors.New("service token file: each entry needs sha256 (hex) and a subject starting with svc:")
		}
		for _, r := range t.Roles {
			if r != config.RoleRequester && r != config.RoleViewer {
				return nil, fmt.Errorf("service token %s: a service may hold only the requester and viewer roles, not %q", t.Subject, r)
			}
		}
	}
	return out, nil
}

// Server is the HTTP server.
type Server struct {
	cfg      *config.Config
	svc      *ticket.Service
	st       *store.Store
	idp      *oidc.Provider
	tokens   []ServiceToken
	tmpl     *template.Template
	origin   string
	secure   bool
	log      *slog.Logger
	sessName string
}

// New builds the server.
func New(cfg *config.Config, svc *ticket.Service, st *store.Store, idp *oidc.Provider, tokens []ServiceToken, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil {
		return nil, err
	}
	t, err := template.New("").Funcs(template.FuncMap{
		"ts":    func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05Z") },
		"short": func(s string) string { return shortDigest(s) },
		"has":   func(a ticket.Actor, r string) bool { return a.Has(r) },
	}).ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	secure := !cfg.InsecureCookies
	name := "skdesk_session"
	if secure {
		name = "__Host-skdesk_session"
	}
	return &Server{cfg: cfg, svc: svc, st: st, idp: idp, tokens: tokens, tmpl: t, origin: u.Scheme + "://" + u.Host, secure: secure, log: log,
		sessName: name}, nil
}

func shortDigest(s string) string {
	if len(s) > 19 {
		return s[:19] + "…"
	}
	return s
}

// Routes returns the handler.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.Handle("GET /static/", http.FileServerFS(assets))
	mux.HandleFunc("GET /api/v1/keyset", s.keyset)

	mux.HandleFunc("GET /login", s.login)
	mux.HandleFunc("GET /auth/callback", s.callback)
	mux.HandleFunc("POST /logout", s.authed(s.logout))

	mux.HandleFunc("GET /{$}", s.authed(s.dashboard))
	mux.HandleFunc("GET /reviews/{id}", s.authed(s.detail))
	mux.HandleFunc("POST /reviews/{id}/approve", s.authed(s.approveForm))
	mux.HandleFunc("POST /reviews/{id}/reject", s.authed(s.rejectForm))
	mux.HandleFunc("POST /approvals/{id}/revoke", s.authed(s.revokeForm))
	mux.HandleFunc("GET /audit", s.authed(s.auditPage))

	mux.HandleFunc("GET /api/v1/reviews", s.authed(s.apiList))
	mux.HandleFunc("POST /api/v1/reviews", s.authed(s.apiCreate))
	mux.HandleFunc("GET /api/v1/reviews/{id}", s.authed(s.apiGet))
	mux.HandleFunc("GET /api/v1/reviews/{id}/approval", s.authed(s.apiApproval))
	mux.HandleFunc("POST /api/v1/reviews/{id}/approve", s.authed(s.apiApprove))
	mux.HandleFunc("POST /api/v1/reviews/{id}/reject", s.authed(s.apiReject))
	mux.HandleFunc("POST /api/v1/approvals/{id}/revoke", s.authed(s.apiRevoke))
	mux.HandleFunc("GET /api/v1/audit/verify", s.authed(s.apiAuditVerify))
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// ---- authentication ----

type reqCtx struct {
	actor   ticket.Actor
	session *store.Session
}

type ctxKey struct{}

func current(r *http.Request) reqCtx { c, _ := r.Context().Value(ctxKey{}).(reqCtx); return c }

func isAPI(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/api/") }

// authed resolves the caller and enforces CSRF on unsafe methods for cookie sessions.
func (s *Server) authed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		}
		if ah := r.Header.Get("Authorization"); ah != "" {
			tok, ok := strings.CutPrefix(ah, "Bearer ")
			st, found := s.matchToken(strings.TrimSpace(tok))
			if !ok || !found {
				w.Header().Set("WWW-Authenticate", `Bearer realm="skdesk"`)
				s.fail(w, r, 401, "UNAUTHORIZED", "invalid bearer token")
				return
			}
			a := ticket.Actor{Subject: st.Subject, Roles: st.Roles, Service: true}
			next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, reqCtx{actor: a})))
			return
		}
		se, ok := s.session(r)
		if !ok {
			if r.Method == http.MethodGet && !isAPI(r) {
				http.Redirect(w, r, "/login?return_to="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
				return
			}
			s.fail(w, r, 401, "UNAUTHORIZED", "login required")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if err := s.checkCSRF(r, se); err != nil {
				s.fail(w, r, 403, "CSRF", err.Error())
				return
			}
		}
		a := ticket.Actor{Subject: se.Subject, Email: se.Email, Username: se.Username, Name: se.Name, Roles: se.Roles, AuthTime: se.AuthTime,
			ACR: se.ACR, AMR: se.AMR, MFA: se.MFA}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, reqCtx{actor: a, session: &se})))
	}
}

func (s *Server) matchToken(tok string) (ServiceToken, bool) {
	if tok == "" {
		return ServiceToken{}, false
	}
	sum := sha256.Sum256([]byte(tok))
	presented := hex.EncodeToString(sum[:])
	var found ServiceToken
	ok := 0
	for _, t := range s.tokens {
		if subtle.ConstantTimeCompare([]byte(presented), []byte(strings.ToLower(t.SHA256))) == 1 {
			found, ok = t, 1
		}
	}
	return found, ok == 1
}

func (s *Server) session(r *http.Request) (store.Session, bool) {
	c, err := r.Cookie(s.sessName)
	if err != nil || c.Value == "" {
		return store.Session{}, false
	}
	se, err := s.st.SessionByHash(r.Context(), store.HashToken(c.Value))
	if err != nil {
		return store.Session{}, false
	}
	return se, true
}

func (s *Server) checkCSRF(r *http.Request, se store.Session) error {
	if o := r.Header.Get("Origin"); o != "" && o != s.origin {
		return errors.New("cross-origin request refused")
	}
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return errors.New("cross-site request refused")
	}
	tok := r.Header.Get("X-CSRF-Token")
	if tok == "" {
		tok = r.PostFormValue("csrf_token")
	}
	if tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(se.CSRF)) != 1 {
		return errors.New("missing or invalid CSRF token")
	}
	return nil
}

// ---- login ----

func safeReturn(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n") {
		return "/"
	}
	return p
}

func (s *Server) cookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode}
}

func (s *Server) loginCookieName() string {
	if s.secure {
		return "__Host-skdesk_login"
	}
	return "skdesk_login"
}

// login starts an authorization-code + PKCE login. reauth=1 forces a fresh authentication (max_age=0, prompt=login): the step-up for approving.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	state, err1 := oidc.RandomToken(32)
	nonce, err2 := oidc.RandomToken(32)
	verifier, err3 := oidc.RandomToken(48)
	if err := errors.Join(err1, err2, err3); err != nil {
		s.fail(w, r, 500, "INTERNAL", "randomness unavailable")
		return
	}
	ret := safeReturn(r.URL.Query().Get("return_to"))
	if err := s.st.InsertLoginState(r.Context(), store.LoginState{StateHash: store.HashToken(state), CodeVerifier: verifier, Nonce: nonce, ReturnTo: ret,
		CreatedAt: s.st.Now()}); err != nil {
		s.fail(w, r, 500, "INTERNAL", "cannot start login")
		return
	}
	http.SetCookie(w, s.cookie(s.loginCookieName(), state, 600))
	ar := oidc.AuthRequest{State: state, Nonce: nonce, CodeVerifier: verifier, MaxAge: s.cfg.OIDC.MaxAuthAgeSeconds, ACRValues: s.cfg.OIDC.ACRValues}
	if r.URL.Query().Get("reauth") == "1" {
		ar.MaxAge, ar.Prompt = 0, "login"
	}
	http.Redirect(w, r, s.idp.AuthCodeURL(ar), http.StatusFound)
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	c, err := r.Cookie(s.loginCookieName())
	http.SetCookie(w, s.cookie(s.loginCookieName(), "", -1))
	state := q.Get("state")
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		s.svc.RecordLogin(r.Context(), "anonymous", "login.refused", map[string]any{"reason": "state mismatch"})
		s.fail(w, r, 400, "LOGIN", "login state mismatch; start again")
		return
	}
	ls, err := s.st.TakeLoginState(r.Context(), store.HashToken(state), 10*time.Minute)
	if err != nil {
		s.fail(w, r, 400, "LOGIN", "unknown or expired login; start again")
		return
	}
	if e := q.Get("error"); e != "" {
		s.svc.RecordLogin(r.Context(), "anonymous", "login.refused", map[string]any{"reason": "idp error"})
		s.fail(w, r, 401, "LOGIN", "the identity provider refused the login")
		return
	}
	claims, err := s.idp.Exchange(r.Context(), q.Get("code"), ls.CodeVerifier, ls.Nonce)
	if err != nil {
		s.svc.RecordLogin(r.Context(), "anonymous", "login.refused", map[string]any{"reason": err.Error()})
		s.fail(w, r, 401, "LOGIN", "login failed")
		return
	}
	roles := s.rolesFor(claims.Groups)
	if len(roles) == 0 {
		s.svc.RecordLogin(r.Context(), claims.Subject, "login.refused", map[string]any{"reason": "no skdesk role"})
		s.fail(w, r, 403, "FORBIDDEN", "your account holds no skdesk role")
		return
	}
	mfa := (claims.ACR != "" && slices.Contains(s.cfg.OIDC.RequiredACR, claims.ACR))
	for _, a := range claims.AMR {
		mfa = mfa || slices.Contains(s.cfg.OIDC.MFAAMR, a)
	}
	id, err := oidc.RandomToken(32)
	csrf, err2 := oidc.RandomToken(32)
	if err != nil || err2 != nil {
		s.fail(w, r, 500, "INTERNAL", "randomness unavailable")
		return
	}
	if old, ok := s.session(r); ok {
		_ = s.st.DeleteSession(r.Context(), old.IDHash)
	}
	now := s.st.Now()
	se := store.Session{IDHash: store.HashToken(id), Subject: claims.Subject, Email: claims.Email, Name: claims.Name, Username: claims.PreferredUsername,
		Groups: claims.Groups, Roles: roles, AuthTime: claims.AuthTime, ACR: claims.ACR, AMR: claims.AMR, MFA: mfa, CSRF: csrf, CreatedAt: now,
		ExpiresAt: now.Add(time.Duration(s.cfg.SessionTTLSeconds) * time.Second)}
	if err := s.st.InsertSession(r.Context(), se); err != nil {
		s.fail(w, r, 500, "INTERNAL", "cannot create session")
		return
	}
	s.svc.RecordLogin(r.Context(), claims.Subject, "login", map[string]any{"roles": roles, "acr": claims.ACR, "amr": claims.AMR, "mfa": mfa,
		"auth_time": claims.AuthTime.Format(time.RFC3339)})
	http.SetCookie(w, s.cookie(s.sessName, id, s.cfg.SessionTTLSeconds))
	http.Redirect(w, r, safeReturn(ls.ReturnTo), http.StatusSeeOther)
}

func (s *Server) rolesFor(groups []string) []string {
	var out []string
	for _, role := range config.AllRoles {
		for _, g := range s.cfg.Roles[role] {
			if slices.Contains(groups, g) {
				out = append(out, role)
				break
			}
		}
	}
	return out
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	c := current(r)
	if c.session != nil {
		_ = s.st.DeleteSession(r.Context(), c.session.IDHash)
		s.svc.RecordLogin(r.Context(), c.actor.Subject, "logout", nil)
	}
	http.SetCookie(w, s.cookie(s.sessName, "", -1))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ---- pages ----

type page struct {
	Title      string
	Actor      ticket.Actor
	CSRF       string
	Items      []store.Item
	Detail     *ticket.Detail
	Error      string
	StepUp     bool
	ReturnTo   string
	Envelope   string
	Audit      []store.AuditEntry
	AuditOK    bool
	AuditHead  string
	AuditError string
	Required   int
	FreshFor   string
}

func (s *Server) render(w http.ResponseWriter, status int, name string, p page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.tmpl.ExecuteTemplate(w, name, p); err != nil {
		s.log.Error("template", "err", err)
	}
}

func (s *Server) basePage(r *http.Request, title string) page {
	c := current(r)
	p := page{Title: title, Actor: c.actor, FreshFor: s.cfg.MaxAuthAge().String()}
	if c.session != nil {
		p.CSRF = c.session.CSRF
	}
	return p
}

func canView(a ticket.Actor) bool {
	return a.Has(config.RoleViewer) || a.Has(config.RoleRequester) || a.Has(config.RoleApprover) || a.Has(config.RoleAdmin)
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	p := s.basePage(r, "Review queue")
	if !canView(p.Actor) {
		s.fail(w, r, 403, "FORBIDDEN", "no role")
		return
	}
	items, err := s.svc.List(r.Context())
	if err != nil {
		s.fail(w, r, 500, "INTERNAL", "cannot list")
		return
	}
	p.Items = items
	s.render(w, 200, "dashboard.html", p)
}

func (s *Server) detail(w http.ResponseWriter, r *http.Request) {
	p := s.basePage(r, "Review")
	if !canView(p.Actor) {
		s.fail(w, r, 403, "FORBIDDEN", "no role")
		return
	}
	d, err := s.svc.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failErr(w, r, err)
		return
	}
	p.Detail = &d
	p.Title = "Review " + d.Item.ID
	for _, a := range d.Approvals {
		if len(a.Envelope) > 0 {
			p.Envelope = string(a.Envelope)
		}
	}
	s.render(w, 200, "detail.html", p)
}

func (s *Server) approveForm(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, _, err := s.svc.Approve(r.Context(), current(r).actor, id, r.PostFormValue("comment")); err != nil {
		s.failErr(w, r, err)
		return
	}
	http.Redirect(w, r, "/reviews/"+url.PathEscape(id), http.StatusSeeOther)
}

func (s *Server) rejectForm(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.svc.Reject(r.Context(), current(r).actor, id, r.PostFormValue("reason")); err != nil {
		s.failErr(w, r, err)
		return
	}
	http.Redirect(w, r, "/reviews/"+url.PathEscape(id), http.StatusSeeOther)
}

func (s *Server) revokeForm(w http.ResponseWriter, r *http.Request) {
	a, err := s.svc.RequestRevocation(r.Context(), current(r).actor, r.PathValue("id"), r.PostFormValue("reason"))
	if err != nil {
		s.failErr(w, r, err)
		return
	}
	http.Redirect(w, r, "/reviews/"+url.PathEscape(a.ItemID), http.StatusSeeOther)
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	p := s.basePage(r, "Audit log")
	if !p.Actor.Has(config.RoleAdmin) {
		s.fail(w, r, 403, "FORBIDDEN", "admin role required")
		return
	}
	entries, err := s.st.AuditLog(r.Context(), "")
	if err != nil {
		s.fail(w, r, 500, "INTERNAL", "cannot read audit log")
		return
	}
	p.Audit = entries
	_, head, verr := s.st.VerifyAudit(r.Context())
	p.AuditOK, p.AuditHead = verr == nil, head
	if verr != nil {
		p.AuditError = verr.Error()
	}
	s.render(w, 200, "audit.html", p)
}

// ---- API ----

func (s *Server) keyset(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, s.svc.KeySet()) }

func (s *Server) apiList(w http.ResponseWriter, r *http.Request) {
	if !canView(current(r).actor) {
		s.fail(w, r, 403, "FORBIDDEN", "no role")
		return
	}
	items, err := s.svc.List(r.Context())
	if err != nil {
		s.failErr(w, r, err)
		return
	}
	if items == nil {
		items = []store.Item{}
	}
	writeJSON(w, 200, items)
}

func decodeStrict(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after the JSON object")
	}
	return nil
}

func (s *Server) apiCreate(w http.ResponseWriter, r *http.Request) {
	var req ticket.CreateRequest
	if err := decodeStrict(r, &req); err != nil {
		s.fail(w, r, 400, "INVALID", err.Error())
		return
	}
	it, err := s.svc.Create(r.Context(), current(r).actor, req)
	if err != nil {
		s.failErr(w, r, err)
		return
	}
	writeJSON(w, 201, it)
}

func (s *Server) apiGet(w http.ResponseWriter, r *http.Request) {
	if !canView(current(r).actor) {
		s.fail(w, r, 403, "FORBIDDEN", "no role")
		return
	}
	d, err := s.svc.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failErr(w, r, err)
		return
	}
	writeJSON(w, 200, d)
}

func (s *Server) apiApproval(w http.ResponseWriter, r *http.Request) {
	if !canView(current(r).actor) {
		s.fail(w, r, 403, "FORBIDDEN", "no role")
		return
	}
	a, err := s.svc.IssuedApproval(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failErr(w, r, err)
		return
	}
	env, err := approval.UnmarshalEnvelope(a.Envelope)
	if err != nil {
		s.fail(w, r, 500, "INTERNAL", "stored envelope is malformed")
		return
	}
	writeJSON(w, 200, map[string]any{"approval_id": a.ApprovalID, "approval_digest": a.Digest, "revocation_id": approval.RevocationPrefix + a.Digest,
		"status": a.Status, "expires_at": a.ExpiresAt, "envelope": env})
}

type decisionBody struct {
	Comment string `json:"comment,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

func (s *Server) apiApprove(w http.ResponseWriter, r *http.Request) {
	var b decisionBody
	if err := decodeStrict(r, &b); err != nil {
		s.fail(w, r, 400, "INVALID", err.Error())
		return
	}
	it, rel, err := s.svc.Approve(r.Context(), current(r).actor, r.PathValue("id"), b.Comment)
	if err != nil {
		s.failErr(w, r, err)
		return
	}
	out := map[string]any{"item": it, "released": rel != nil}
	if rel != nil {
		env, _ := approval.UnmarshalEnvelope(rel.Envelope)
		out["approval"] = map[string]any{"approval_id": rel.ApprovalID, "approval_digest": rel.Digest, "envelope": env}
	}
	writeJSON(w, 200, out)
}

func (s *Server) apiReject(w http.ResponseWriter, r *http.Request) {
	var b decisionBody
	if err := decodeStrict(r, &b); err != nil {
		s.fail(w, r, 400, "INVALID", err.Error())
		return
	}
	it, err := s.svc.Reject(r.Context(), current(r).actor, r.PathValue("id"), b.Reason)
	if err != nil {
		s.failErr(w, r, err)
		return
	}
	writeJSON(w, 200, it)
}

func (s *Server) apiRevoke(w http.ResponseWriter, r *http.Request) {
	var b decisionBody
	if err := decodeStrict(r, &b); err != nil {
		s.fail(w, r, 400, "INVALID", err.Error())
		return
	}
	a, err := s.svc.RequestRevocation(r.Context(), current(r).actor, r.PathValue("id"), b.Reason)
	if err != nil {
		s.failErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"approval_id": a.ApprovalID, "status": a.Status, "revocation_id": approval.RevocationPrefix + a.Digest})
}

func (s *Server) apiAuditVerify(w http.ResponseWriter, r *http.Request) {
	if !current(r).actor.Has(config.RoleAdmin) {
		s.fail(w, r, 403, "FORBIDDEN", "admin role required")
		return
	}
	n, head, err := s.st.VerifyAudit(r.Context())
	if err != nil {
		writeJSON(w, 409, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "entries": n, "head": head})
}

// ---- errors ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	if isAPI(r) || current(r).actor.Service {
		writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
		return
	}
	p := s.basePage(r, "Error")
	p.Error = msg
	p.StepUp = code == "STEP_UP_REQUIRED"
	p.ReturnTo = r.URL.Path
	if strings.HasPrefix(r.URL.Path, "/reviews/") {
		p.ReturnTo = "/reviews/" + r.PathValue("id")
	}
	s.render(w, status, "error.html", p)
}

func (s *Server) failErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ticket.ErrStepUp):
		s.fail(w, r, 403, "STEP_UP_REQUIRED", err.Error())
	case errors.Is(err, ticket.ErrSoD):
		s.fail(w, r, 403, "SEPARATION_OF_DUTIES", err.Error())
	case errors.Is(err, ticket.ErrForbidden), errors.Is(err, ticket.ErrNoApproverKy):
		s.fail(w, r, 403, "FORBIDDEN", err.Error())
	case errors.Is(err, ticket.ErrInvalid):
		s.fail(w, r, 400, "INVALID", err.Error())
	case errors.Is(err, ticket.ErrConflict):
		s.fail(w, r, 409, "CONFLICT", err.Error())
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, r, 404, "NOT_FOUND", "not found")
	case errors.Is(err, ticket.ErrUnavailable):
		s.fail(w, r, 502, "UNAVAILABLE", err.Error())
	default:
		s.log.Error("request failed", "path", r.URL.Path, "err", err)
		s.fail(w, r, 500, "INTERNAL", "internal error")
	}
}
