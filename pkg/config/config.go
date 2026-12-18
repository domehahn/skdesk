// Package config loads skdesk's configuration file and enforces the production invariants.
//
// Secrets never appear in the configuration file or on the command line: the OIDC client secret, the Transit token, the skgate token and the
// service tokens are read from files the configuration names.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/domehahn/skdesk/pkg/signer"
)

// Roles.
const (
	RoleViewer    = "viewer"
	RoleRequester = "requester"
	RoleApprover  = "approver"
	RoleAdmin     = "admin"
)

// AllRoles in display order.
var AllRoles = []string{RoleViewer, RoleRequester, RoleApprover, RoleAdmin}

// Config is the configuration file.
type Config struct {
	// Mode is "production" or "development". Production enforces the invariants of Validate.
	Mode      string `json:"mode"`
	Listen    string `json:"listen"`
	PublicURL string `json:"public_url"`
	Database  string `json:"database"`

	OIDC OIDC `json:"oidc"`
	// Roles maps a skdesk role to the IdP groups that grant it.
	Roles    map[string][]string `json:"roles"`
	Approval ApprovalPolicy      `json:"approval"`

	Transit   *Transit   `json:"transit,omitempty"`
	Approvers []Approver `json:"approvers"`

	Skgate *Skgate `json:"skgate,omitempty"`
	// ServiceTokensFile is a JSON file [{"sha256":"<hex of token>","subject":"svc:adp","roles":["requester"]}] for machine intake.
	ServiceTokensFile string `json:"service_tokens_file,omitempty"`
	// SessionTTLSeconds bounds a login session (default 8 h).
	SessionTTLSeconds int `json:"session_ttl_seconds,omitempty"`
	// InsecureCookies drops the Secure cookie attribute (development over plain http only; refused in production).
	InsecureCookies bool `json:"insecure_cookies,omitempty"`
}

// OIDC is the generic OpenID Connect relying-party configuration (authorization code + PKCE).
type OIDC struct {
	Issuer           string   `json:"issuer"`
	ClientID         string   `json:"client_id"`
	ClientSecretFile string   `json:"client_secret_file,omitempty"`
	Scopes           []string `json:"scopes,omitempty"`
	GroupsClaim      string   `json:"groups_claim,omitempty"`
	// RequiredACR: an ID token whose acr is one of these counts as multi-factor.
	RequiredACR []string `json:"required_acr,omitempty"`
	// MFAAMR: an ID token whose amr contains one of these counts as multi-factor.
	MFAAMR []string `json:"mfa_amr,omitempty"`
	// ACRValues is sent as acr_values in the authorization request (optional).
	ACRValues string `json:"acr_values,omitempty"`
	// MaxAuthAgeSeconds: approving and revoking require auth_time no older than this (default 900).
	MaxAuthAgeSeconds int `json:"max_auth_age_seconds,omitempty"`
}

// ApprovalPolicy configures issuance.
type ApprovalPolicy struct {
	// TTLSeconds is the validity of an issued approval (default 3600). MaxTTLSeconds caps it (default 86400).
	TTLSeconds    int `json:"ttl_seconds,omitempty"`
	MaxTTLSeconds int `json:"max_ttl_seconds,omitempty"`
	// ProductionEnvironments are the environments the two-person rule applies to (default ["production","prod"]).
	ProductionEnvironments []string `json:"production_environments,omitempty"`
	// TwoPersonRule requires two distinct approvers for items in a production environment. Default: on in production mode, off otherwise.
	TwoPersonRule *bool `json:"two_person_rule,omitempty"`
	// Capabilities limits the capabilities an item may ask for (empty = any).
	Capabilities []string `json:"capabilities,omitempty"`
}

// Transit is the OpenBao/Vault Transit endpoint holding the approver keys.
type Transit struct {
	Addr      string `json:"addr"`
	Mount     string `json:"mount,omitempty"`
	TokenFile string `json:"token_file"`
}

// Approver binds a human identity (OIDC subject) to their approver key.
type Approver struct {
	// Subject is the OIDC "sub" of the approver.
	Subject string `json:"subject"`
	// KeyID is the id published to skgate; default "jwt:<subject>" (skgate's principal naming, so its SoD check compares like with like).
	KeyID string `json:"key_id,omitempty"`
	// TransitKey is the key name in Transit (production). KeyFile is a hex seed file (development only).
	TransitKey string `json:"transit_key,omitempty"`
	KeyFile    string `json:"key_file,omitempty"`
	// Scope of the key as published to skgate. Production requires both lists.
	Environments []string `json:"environments,omitempty"`
	Tenants      []string `json:"tenants,omitempty"`
	NotBefore    string   `json:"not_before,omitempty"`
	NotAfter     string   `json:"not_after,omitempty"`
}

// Skgate is the skgate API used to request approval revocations.
type Skgate struct {
	URL       string `json:"url"`
	TokenFile string `json:"token_file"`
}

// Load reads and validates a configuration file (unknown members refused).
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	c.Defaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Production reports production mode.
func (c *Config) Production() bool { return c.Mode == "production" }

// Defaults fills unset values.
func (c *Config) Defaults() {
	if c.Mode == "" {
		c.Mode = "development"
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if len(c.OIDC.Scopes) == 0 {
		c.OIDC.Scopes = []string{"openid", "profile", "email", "groups"}
	}
	if c.OIDC.GroupsClaim == "" {
		c.OIDC.GroupsClaim = "groups"
	}
	if c.OIDC.MaxAuthAgeSeconds == 0 {
		c.OIDC.MaxAuthAgeSeconds = 900
	}
	if c.Approval.TTLSeconds == 0 {
		c.Approval.TTLSeconds = 3600
	}
	if c.Approval.MaxTTLSeconds == 0 {
		c.Approval.MaxTTLSeconds = 86400
	}
	if len(c.Approval.ProductionEnvironments) == 0 {
		c.Approval.ProductionEnvironments = []string{"production", "prod"}
	}
	if c.Approval.TwoPersonRule == nil {
		v := c.Production()
		c.Approval.TwoPersonRule = &v
	}
	if c.SessionTTLSeconds == 0 {
		c.SessionTTLSeconds = 8 * 3600
	}
	if c.Transit != nil && c.Transit.Mount == "" {
		c.Transit.Mount = "transit"
	}
	for i := range c.Approvers {
		if c.Approvers[i].KeyID == "" {
			c.Approvers[i].KeyID = "jwt:" + c.Approvers[i].Subject
		}
	}
}

// MaxAuthAge is the freshness bound for approving and revoking.
func (c *Config) MaxAuthAge() time.Duration {
	return time.Duration(c.OIDC.MaxAuthAgeSeconds) * time.Second
}

// TTL is the approval validity.
func (c *Config) TTL() time.Duration { return time.Duration(c.Approval.TTLSeconds) * time.Second }

// RequiredApprovals is the number of distinct approvers an item in env needs.
func (c *Config) RequiredApprovals(env string) int {
	if c.Approval.TwoPersonRule != nil && *c.Approval.TwoPersonRule {
		for _, e := range c.Approval.ProductionEnvironments {
			if e == env {
				return 2
			}
		}
	}
	return 1
}

func httpsOrLoopback(raw string, production bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q is not an absolute URL", raw)
	}
	if u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%q must not carry credentials or a fragment", raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && !production && signer.IsLoopbackHost(u.Hostname()) {
		return nil
	}
	if production {
		return fmt.Errorf("%q must be https in production", raw)
	}
	return fmt.Errorf("%q must be https (plain http only to a loopback address outside production)", raw)
}

// Validate checks the configuration; in production mode it enforces the production invariants.
func (c *Config) Validate() error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	prod := c.Production()
	if c.Mode != "production" && c.Mode != "development" {
		add("mode must be production or development")
	}
	if c.Database == "" {
		add("database: a file path is required")
	}
	if c.PublicURL == "" {
		add("public_url is required")
	} else if err := httpsOrLoopback(c.PublicURL, prod); err != nil {
		add("public_url: %v", err)
	}
	if c.OIDC.Issuer == "" || c.OIDC.ClientID == "" {
		add("oidc.issuer and oidc.client_id are required: skdesk has no anonymous or local-password mode")
	} else if err := httpsOrLoopback(c.OIDC.Issuer, prod); err != nil {
		add("oidc.issuer: %v", err)
	}
	if len(c.OIDC.RequiredACR) == 0 && len(c.OIDC.MFAAMR) == 0 {
		add("oidc.required_acr or oidc.mfa_amr is required: approving needs a multi-factor login and skdesk must know how the IdP reports one")
	}
	if c.OIDC.MaxAuthAgeSeconds < 0 || c.OIDC.MaxAuthAgeSeconds > 3600 {
		add("oidc.max_auth_age_seconds must be between 1 and 3600")
	}
	for role := range c.Roles {
		known := false
		for _, r := range AllRoles {
			known = known || r == role
		}
		if !known {
			add("roles: unknown role %q", role)
		}
	}
	if len(c.Roles[RoleApprover]) == 0 {
		add("roles.approver: at least one IdP group is required")
	}
	if c.Approval.TTLSeconds < 60 || c.Approval.TTLSeconds > c.Approval.MaxTTLSeconds {
		add("approval.ttl_seconds must be between 60 and approval.max_ttl_seconds")
	}
	if c.Approval.MaxTTLSeconds > 7*86400 {
		add("approval.max_ttl_seconds must not exceed 7 days")
	}
	seenSub, seenKey := map[string]bool{}, map[string]bool{}
	for i, a := range c.Approvers {
		where := fmt.Sprintf("approvers[%d]", i)
		if strings.TrimSpace(a.Subject) == "" {
			add("%s: subject is required", where)
		}
		if seenSub[a.Subject] || seenKey[a.KeyID] {
			add("%s: duplicate subject or key id", where)
		}
		seenSub[a.Subject], seenKey[a.KeyID] = true, true
		switch {
		case a.TransitKey != "" && a.KeyFile != "":
			add("%s: transit_key and key_file are exclusive", where)
		case a.TransitKey == "" && a.KeyFile == "":
			add("%s: transit_key (or, outside production, key_file) is required", where)
		case a.KeyFile != "" && prod:
			add("%s: %v", where, signer.ErrFileKeyInProduction)
		case a.TransitKey != "" && c.Transit == nil:
			add("%s: transit_key needs the transit section", where)
		}
		if prod && (len(a.Environments) == 0 || len(a.Tenants) == 0) {
			add("%s: production requires an explicit key scope (environments and tenants)", where)
		}
		for _, b := range []string{a.NotBefore, a.NotAfter} {
			if b != "" {
				if _, err := time.Parse(time.RFC3339, b); err != nil {
					add("%s: invalid validity bound %q", where, b)
				}
			}
		}
	}
	if c.Transit != nil {
		if err := httpsOrLoopbackTransit(c.Transit.Addr); err != nil {
			add("transit.addr: %v", err)
		}
		if c.Transit.TokenFile == "" {
			add("transit.token_file is required")
		}
	}
	if c.Skgate != nil {
		if err := httpsOrLoopback(c.Skgate.URL, prod); err != nil {
			add("skgate.url: %v", err)
		}
		if c.Skgate.TokenFile == "" {
			add("skgate.token_file is required")
		}
	}
	if prod {
		if c.InsecureCookies {
			add("insecure_cookies is refused in production")
		}
		if c.Approval.TwoPersonRule == nil || !*c.Approval.TwoPersonRule {
			add("approval.two_person_rule cannot be disabled in production mode")
		}
		if c.Skgate == nil {
			add("skgate is required in production: approvals must be revocable at the gate")
		}
	}
	if len(errs) > 0 {
		return errors.New("config: " + strings.Join(errs, "; "))
	}
	return nil
}

// Transit follows skgate's rule: https, or plain http to a loopback address (a local agent) in any mode.
func httpsOrLoopbackTransit(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q is not an absolute URL", raw)
	}
	if u.Scheme == "https" || (u.Scheme == "http" && signer.IsLoopbackHost(u.Hostname())) {
		return nil
	}
	return fmt.Errorf("%q must be https (plain http only to a loopback address)", raw)
}

// ReadSecretFile reads a secret from a file, refusing one readable by group or others.
func ReadSecretFile(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("secret file %s is readable by group or others (mode %o)", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("secret file %s is empty", path)
	}
	return s, nil
}
