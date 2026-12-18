package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/domehahn/skdesk/pkg/approval"
	"github.com/domehahn/skdesk/pkg/config"
	"github.com/domehahn/skdesk/pkg/oidc"
	"github.com/domehahn/skdesk/pkg/server"
	"github.com/domehahn/skdesk/pkg/signer"
	"github.com/domehahn/skdesk/pkg/skgateclient"
	"github.com/domehahn/skdesk/pkg/store"
	"github.com/domehahn/skdesk/pkg/ticket"
)

const version = "0.2.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	var err error
	switch os.Args[1] {
	case "version":
		fmt.Printf("skdesk version %s\n", version)
	case "keygen":
		err = handleKeygen(os.Args[2:])
	case "keyset":
		err = handleKeyset(os.Args[2:])
	case "audit-verify":
		err = handleAuditVerify(os.Args[2:])
	case "serve":
		err = handleServe(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "skdesk: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`skdesk — human approval desk producing skgate approval v1 (DSSE)

Usage:
  skdesk serve --config skdesk.json
  skdesk keyset --config skdesk.json        print the approver key set to pin in skgate
  skdesk audit-verify --config skdesk.json  verify the hash-chained audit log
  skdesk keygen --out approver.key          development only: write a file key (mode 0600)
  skdesk version`)
}

func handleKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "path of the new key file (must not exist)")
	keyID := fs.String("key-id", "", "key id for the printed key-set entry (e.g. jwt:<sub>)")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("keygen: --out is required; the private key is never printed")
	}
	pub, err := signer.WriteKeyFile(*out)
	if err != nil {
		return err
	}
	id := *keyID
	if id == "" {
		id = "jwt:<approver-sub>"
	}
	tk, err := approval.NewTrustedKey(id, pub, nil, "", "")
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "wrote", *out, "(development only: production mode refuses file keys)")
	return printJSON(tk)
}

func printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

func loadConfig(args []string, name string) (*config.Config, error) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	path := fs.String("config", "", "configuration file")
	_ = fs.Parse(args)
	if *path == "" {
		return nil, errors.New("--config is required")
	}
	return config.Load(*path)
}

func handleKeyset(args []string) error {
	cfg, err := loadConfig(args, "keyset")
	if err != nil {
		return err
	}
	keys, err := ticket.LoadApprovers(cfg)
	if err != nil {
		return err
	}
	ks := approval.KeySet{SchemaVersion: approval.KeySetSchemaVersion, PayloadType: approval.PayloadType, ApproverKeys: []approval.TrustedKey{}}
	for _, k := range keys {
		ks.ApproverKeys = append(ks.ApproverKeys, k.Trusted)
	}
	return printJSON(ks)
}

func handleAuditVerify(args []string) error {
	cfg, err := loadConfig(args, "audit-verify")
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.Database)
	if err != nil {
		return err
	}
	defer st.Close()
	n, head, err := st.VerifyAudit(context.Background())
	if err != nil {
		return err
	}
	fmt.Printf("audit chain OK: %d entries, head %s\n", n, head)
	return nil
}

func handleServe(args []string) error {
	cfg, err := loadConfig(args, "serve")
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	st, err := store.Open(cfg.Database)
	if err != nil {
		return err
	}
	defer st.Close()
	if _, _, err := st.VerifyAudit(context.Background()); err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}
	keys, err := ticket.LoadApprovers(cfg)
	if err != nil {
		return err
	}
	var revoker ticket.Revoker
	if cfg.Skgate != nil {
		tok, err := config.ReadSecretFile(cfg.Skgate.TokenFile)
		if err != nil {
			return fmt.Errorf("skgate token: %w", err)
		}
		c, err := skgateclient.New(cfg.Skgate.URL, tok, nil)
		if err != nil {
			return err
		}
		revoker = c
	}
	svc, err := ticket.NewService(st, ticket.Options{MaxAuthAge: cfg.MaxAuthAge(), TTL: cfg.TTL(), RequiredApprovals: cfg.RequiredApprovals,
		Capabilities: cfg.Approval.Capabilities, Approvers: keys, Revoker: revoker})
	if err != nil {
		return err
	}
	var secret string
	if cfg.OIDC.ClientSecretFile != "" {
		if secret, err = config.ReadSecretFile(cfg.OIDC.ClientSecretFile); err != nil {
			return fmt.Errorf("oidc client secret: %w", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	idp, err := oidc.Discover(ctx, oidc.Config{Issuer: cfg.OIDC.Issuer, ClientID: cfg.OIDC.ClientID, ClientSecret: secret,
		RedirectURL: strings.TrimRight(cfg.PublicURL, "/") + "/auth/callback", Scopes: cfg.OIDC.Scopes, GroupsClaim: cfg.OIDC.GroupsClaim,
		AllowLoopbackHTTP: !cfg.Production()})
	cancel()
	if err != nil {
		return err
	}
	tokens, err := server.LoadServiceTokens(cfg.ServiceTokensFile)
	if err != nil {
		return err
	}
	srv, err := server.New(cfg, svc, st, idp, tokens, log)
	if err != nil {
		return err
	}
	hs := &http.Server{Addr: cfg.Listen, Handler: srv.Routes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
	log.Info("skdesk listening", "addr", cfg.Listen, "mode", cfg.Mode, "approver_keys", len(keys))
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-errc:
		return err
	case <-sig:
		sctx, c := context.WithTimeout(context.Background(), 15*time.Second)
		defer c()
		return hs.Shutdown(sctx)
	}
}
