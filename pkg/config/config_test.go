package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skdesk/pkg/config"
	"github.com/domehahn/skdesk/pkg/signer"
	"github.com/domehahn/skdesk/pkg/ticket"
)

func prodConfig() *config.Config {
	c := &config.Config{Mode: "production", PublicURL: "https://skdesk.example", Database: "/var/lib/skdesk/skdesk.db",
		OIDC:      config.OIDC{Issuer: "https://idp.example/realms/x", ClientID: "skdesk", RequiredACR: []string{"mfa"}},
		Roles:     map[string][]string{"approver": {"approvers"}},
		Transit:   &config.Transit{Addr: "https://openbao.example:8200", TokenFile: "/run/secrets/transit"},
		Skgate:    &config.Skgate{URL: "https://skgate.example", TokenFile: "/run/secrets/skgate"},
		Approvers: []config.Approver{{Subject: "alice", TransitKey: "skdesk-alice", Environments: []string{"production"}, Tenants: []string{"acme"}}}}
	c.Defaults()
	return c
}

func TestProductionConfigValid(t *testing.T) {
	c := prodConfig()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Approvers[0].KeyID != "jwt:alice" {
		t.Fatalf("default key id %q", c.Approvers[0].KeyID)
	}
	if c.RequiredApprovals("production") != 2 || c.RequiredApprovals("staging") != 1 {
		t.Fatal("two-person rule not on for production by default")
	}
}

func TestProductionRefusals(t *testing.T) {
	off := false
	for name, tc := range map[string]struct {
		mut  func(*config.Config)
		want string
	}{
		"file key":             {func(c *config.Config) { c.Approvers[0].TransitKey, c.Approvers[0].KeyFile = "", "/k" }, "refuses file keys"},
		"two-person off":       {func(c *config.Config) { c.Approval.TwoPersonRule = &off }, "two_person_rule"},
		"insecure cookies":     {func(c *config.Config) { c.InsecureCookies = true }, "insecure_cookies"},
		"http issuer":          {func(c *config.Config) { c.OIDC.Issuer = "http://127.0.0.1:9000" }, "oidc.issuer"},
		"http public url":      {func(c *config.Config) { c.PublicURL = "http://skdesk.example" }, "public_url"},
		"no mfa rule":          {func(c *config.Config) { c.OIDC.RequiredACR = nil }, "required_acr"},
		"no oidc":              {func(c *config.Config) { c.OIDC.Issuer = "" }, "no anonymous"},
		"unscoped key":         {func(c *config.Config) { c.Approvers[0].Tenants = nil }, "explicit key scope"},
		"no skgate":            {func(c *config.Config) { c.Skgate = nil }, "skgate is required"},
		"no approver group":    {func(c *config.Config) { c.Roles = map[string][]string{} }, "roles.approver"},
		"long ttl":             {func(c *config.Config) { c.Approval.TTLSeconds = 2 * 86400 }, "ttl_seconds"},
		"plain transit":        {func(c *config.Config) { c.Transit.Addr = "http://openbao.example:8200" }, "transit.addr"},
		"in-memory database":   {func(c *config.Config) { c.Database = "" }, "database"},
		"stale auth tolerated": {func(c *config.Config) { c.OIDC.MaxAuthAgeSeconds = 7200 }, "max_auth_age"},
	} {
		t.Run(name, func(t *testing.T) {
			c := prodConfig()
			tc.mut(c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestDevelopmentAllowsFileKeyAndLoopback(t *testing.T) {
	c := prodConfig()
	c.Mode, c.PublicURL, c.OIDC.Issuer, c.InsecureCookies = "development", "http://127.0.0.1:8080", "http://127.0.0.1:9000", true
	c.Approvers[0].TransitKey, c.Approvers[0].KeyFile = "", "/k"
	c.Approval.TwoPersonRule = nil
	c.Defaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.RequiredApprovals("production") != 1 {
		t.Fatal("two-person rule on by default outside production mode")
	}
}

// TestProductionRefusesFileKey checks the refusal at every layer: configuration, key loading and the signer constructor.
func TestProductionRefusesFileKey(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "alice.key")
	if _, err := signer.WriteKeyFile(key); err != nil {
		t.Fatal(err)
	}
	if _, err := signer.NewFileSigner(key, "jwt:alice", true); !errors.Is(err, signer.ErrFileKeyInProduction) {
		t.Fatalf("signer: %v", err)
	}
	if _, err := signer.NewFileSigner(key, "jwt:alice", false); err != nil {
		t.Fatalf("development file key: %v", err)
	}
	c := prodConfig()
	c.Transit = nil
	c.Approvers[0].TransitKey, c.Approvers[0].KeyFile = "", key
	if _, err := ticket.LoadApprovers(c); !errors.Is(err, signer.ErrFileKeyInProduction) {
		t.Fatalf("LoadApprovers in production: %v", err)
	}
	cfgPath := filepath.Join(dir, "skdesk.json")
	_ = os.WriteFile(cfgPath, []byte(`{"mode":"production","public_url":"https://d.example","database":"/x.db",
		"oidc":{"issuer":"https://idp.example","client_id":"c","required_acr":["mfa"]},"roles":{"approver":["g"]},
		"skgate":{"url":"https://g.example","token_file":"/t"},
		"approvers":[{"subject":"alice","key_file":"`+key+`","environments":["production"],"tenants":["acme"]}]}`), 0o600)
	if _, err := config.Load(cfgPath); err == nil || !strings.Contains(err.Error(), "refuses file keys") {
		t.Fatalf("config.Load: %v", err)
	}
}

func TestLoadRefusesUnknownMembers(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	_ = os.WriteFile(p, []byte(`{"mode":"development","seed_demo_tickets":true}`), 0o600)
	if _, err := config.Load(p); err == nil {
		t.Fatal("unknown member accepted")
	}
}

func TestSecretFilePermissions(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s")
	_ = os.WriteFile(p, []byte("secret\n"), 0o600)
	if s, err := config.ReadSecretFile(p); err != nil || s != "secret" {
		t.Fatalf("%q %v", s, err)
	}
	_ = os.Chmod(p, 0o644)
	if _, err := config.ReadSecretFile(p); err == nil {
		t.Fatal("world-readable secret accepted")
	}
}
