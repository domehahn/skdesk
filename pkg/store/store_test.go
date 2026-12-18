package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/domehahn/skdesk/pkg/store"
)

func TestOpenRefusesInMemory(t *testing.T) {
	for _, p := range []string{"", ":memory:", "file::memory:?cache=shared"} {
		if _, err := store.Open(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestLoginStateSingleUseAndExpiry(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ls := store.LoginState{StateHash: store.HashToken("s1"), CodeVerifier: "v", Nonce: "n", ReturnTo: "/", CreatedAt: st.Now()}
	if err := st.InsertLoginState(ctx, ls); err != nil {
		t.Fatal(err)
	}
	if _, err := st.TakeLoginState(ctx, ls.StateHash, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := st.TakeLoginState(ctx, ls.StateHash, time.Minute); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("login state reusable")
	}
	old := ls
	old.StateHash, old.CreatedAt = store.HashToken("s2"), st.Now().Add(-time.Hour)
	_ = st.InsertLoginState(ctx, old)
	if _, err := st.TakeLoginState(ctx, old.StateHash, time.Minute); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("expired login state accepted")
	}
}

func TestSessionsSurviveRestartAndExpire(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "d.db")
	st, _ := store.Open(path)
	now := st.Now()
	se := store.Session{IDHash: store.HashToken("sid"), Subject: "alice", Roles: []string{"approver"}, AuthTime: now, MFA: true, CSRF: "c",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := st.InsertSession(ctx, se); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, _ = store.Open(path)
	defer st.Close()
	got, err := st.SessionByHash(ctx, se.IDHash)
	if err != nil || got.Subject != "alice" || !got.MFA || got.Roles[0] != "approver" {
		t.Fatalf("%+v %v", got, err)
	}
	st.SetClock(func() time.Time { return now.Add(2 * time.Hour) })
	if _, err := st.SessionByHash(ctx, se.IDHash); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("expired session accepted")
	}
}
