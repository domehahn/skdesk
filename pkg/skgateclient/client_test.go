package skgateclient_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/domehahn/skdesk/pkg/skgateclient"
)

func TestRevoke(t *testing.T) {
	status := 201
	echo := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.URL.Path != "/api/v1/revocations" || r.Method != "POST" {
			w.WriteHeader(401)
			return
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		w.WriteHeader(status)
		d := in["digest"]
		if !echo {
			d = "approval:sha256:other"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "r1", "digest": d, "revoked_by": "token:abc"})
	}))
	defer srv.Close()
	c, err := skgateclient.New(srv.URL, "tok", nil)
	if err != nil {
		t.Fatal(err)
	}
	r := skgateclient.Revocation{Digest: "approval:sha256:" + "ab", Environment: "production", Tenant: "acme", Reason: "x"}
	if got, err := c.Revoke(context.Background(), r); err != nil || got.ID != "r1" {
		t.Fatalf("%+v %v", got, err)
	}
	echo = false
	if _, err := c.Revoke(context.Background(), r); err == nil {
		t.Fatal("an answer for another digest was accepted")
	}
	echo, status = true, 403
	if _, err := c.Revoke(context.Background(), r); err == nil {
		t.Fatal("a 403 was accepted")
	}
	bad, _ := skgateclient.New(srv.URL, "wrong", nil)
	status = 201
	if _, err := bad.Revoke(context.Background(), r); err == nil {
		t.Fatal("a 401 was accepted")
	}
}
