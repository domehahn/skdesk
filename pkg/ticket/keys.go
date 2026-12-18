package ticket

import (
	"fmt"

	"github.com/domehahn/skdesk/pkg/approval"
	"github.com/domehahn/skdesk/pkg/config"
	"github.com/domehahn/skdesk/pkg/signer"
)

// LoadApprovers opens every configured approver key: Transit keys (pinned at their latest version) and, outside production, key files. Production
// mode refuses a file key here as well as in config.Validate.
func LoadApprovers(cfg *config.Config) ([]ApproverKey, error) {
	var token string
	if cfg.Transit != nil {
		t, err := config.ReadSecretFile(cfg.Transit.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("transit token: %w", err)
		}
		token = t
	}
	var out []ApproverKey
	for _, a := range cfg.Approvers {
		var s signer.Signer
		var err error
		switch {
		case a.TransitKey != "":
			s, err = signer.NewTransitSigner(signer.TransitConfig{Addr: cfg.Transit.Addr, Mount: cfg.Transit.Mount, Key: a.TransitKey, Token: token, KeyID: a.KeyID})
		case a.KeyFile != "":
			s, err = signer.NewFileSigner(a.KeyFile, a.KeyID, cfg.Production())
		default:
			err = signer.ErrNoKey
		}
		if err != nil {
			return nil, fmt.Errorf("approver %s: %w", a.Subject, err)
		}
		k, err := ApproverKeyFor(a, s)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// ApproverKeyFor makes the key-set entry of an approver's signer.
func ApproverKeyFor(a config.Approver, s signer.Signer) (ApproverKey, error) {
	var scope *approval.KeyScope
	if len(a.Environments) > 0 || len(a.Tenants) > 0 {
		scope = &approval.KeyScope{Environments: a.Environments, Tenants: a.Tenants}
	}
	tk, err := approval.NewTrustedKey(s.KeyID(), s.Public(), scope, a.NotBefore, a.NotAfter)
	if err != nil {
		return ApproverKey{}, err
	}
	return ApproverKey{Subject: a.Subject, Signer: s, Trusted: tk}, nil
}
