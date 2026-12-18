package signer

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
)

// ErrFileKeyInProduction is the refusal of a file key in production mode.
var ErrFileKeyInProduction = errors.New("signer: production mode refuses file keys; approver keys must be held in OpenBao Transit")

// FileSigner holds an Ed25519 key read from a local file. It exists for development and tests only.
type FileSigner struct {
	keyID string
	priv  ed25519.PrivateKey
}

// NewFileSigner reads a hex Ed25519 seed (32 bytes) or private key (64 bytes) from path. It refuses in production mode, refuses a key file that
// is readable by group or others, and refuses an empty key id.
func NewFileSigner(path, keyID string, production bool) (*FileSigner, error) {
	if production {
		return nil, ErrFileKeyInProduction
	}
	if strings.TrimSpace(keyID) == "" {
		return nil, errors.New("signer: a key id is required")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("signer: %w", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("signer: key file %s is readable by group or others (mode %o); chmod 600 it", path, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("signer: %w", err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, errors.New("signer: key file is not hex")
	}
	var priv ed25519.PrivateKey
	switch len(b) {
	case ed25519.SeedSize:
		priv = ed25519.NewKeyFromSeed(b)
	case ed25519.PrivateKeySize:
		priv = ed25519.NewKeyFromSeed(b[:ed25519.SeedSize])
		if !priv.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(b[ed25519.SeedSize:])) {
			return nil, errors.New("signer: key file holds an inconsistent private key")
		}
	default:
		return nil, fmt.Errorf("signer: key file holds %d bytes, want a 32-byte seed or a 64-byte private key", len(b))
	}
	return &FileSigner{keyID: keyID, priv: priv}, nil
}

// NewMemorySigner wraps an in-memory key (tests only; never reachable from configuration).
func NewMemorySigner(keyID string, priv ed25519.PrivateKey) *FileSigner {
	return &FileSigner{keyID: keyID, priv: priv}
}

func (f *FileSigner) KeyID() string             { return f.keyID }
func (f *FileSigner) Public() ed25519.PublicKey { return f.priv.Public().(ed25519.PublicKey) }
func (f *FileSigner) Custody() string           { return CustodyFile }

func (f *FileSigner) SignMessage(msg []byte) ([]byte, error) {
	return ed25519.Sign(f.priv, msg), nil
}

// WriteKeyFile writes a new random Ed25519 seed (hex) to path with mode 0600 and refuses to overwrite an existing file.
func WriteKeyFile(path string) (ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.WriteString(hex.EncodeToString(priv.Seed()) + "\n"); err != nil {
		return nil, err
	}
	return pub, f.Sync()
}
