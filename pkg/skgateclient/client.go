// Package skgateclient requests revocations at skgate (POST /api/v1/revocations).
//
// skgate requires the admin role for revocations and records the authenticated principal of the call (skdesk's service identity) as
// revoked_by; the human who asked for the revocation is named in the reason and in skdesk's own audit log.
package skgateclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to one skgate.
type Client struct {
	base   string
	token  string
	client *http.Client
}

// New makes a client. The token is a skgate bearer credential with the admin role (read from a file by the caller).
func New(baseURL, token string, hc *http.Client) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Host == "" {
		return nil, errors.New("skgate: invalid URL")
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("skgate: a token is required")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	cc := *hc
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{base: u.String(), token: strings.TrimSpace(token), client: &cc}, nil
}

// Revocation is the body of POST /api/v1/revocations (skgate revocationRequest; skgate refuses unknown members).
type Revocation struct {
	Digest      string `json:"digest"`
	Environment string `json:"environment,omitempty"`
	Tenant      string `json:"tenant,omitempty"`
	Reason      string `json:"reason,omitempty"`
	IncidentID  string `json:"incident_id,omitempty"`
}

// Recorded is skgate's answer (store.Revocation).
type Recorded struct {
	ID          string    `json:"id"`
	Digest      string    `json:"digest"`
	Environment string    `json:"environment"`
	Tenant      string    `json:"tenant,omitempty"`
	RevokedBy   string    `json:"revoked_by"`
	RevokedAt   time.Time `json:"revoked_at"`
}

// Revoke records a revocation at skgate. Only a 201 with an answer naming the same digest is success.
func (c *Client) Revoke(ctx context.Context, r Revocation) (Recorded, error) {
	body, _ := json.Marshal(r)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/v1/revocations", bytes.NewReader(body))
	if err != nil {
		return Recorded{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return Recorded{}, fmt.Errorf("skgate: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated {
		var e struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		return Recorded{}, fmt.Errorf("skgate: revocation refused: %s %s", resp.Status, e.Error.Code)
	}
	var out Recorded
	if err := json.Unmarshal(b, &out); err != nil || out.Digest != r.Digest {
		return Recorded{}, errors.New("skgate: malformed revocation answer")
	}
	return out, nil
}
