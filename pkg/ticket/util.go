package ticket

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// newItemID is a random review item id ("rev-<24 hex>"; only characters the approval_id pattern allows).
func newItemID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "rev-" + hex.EncodeToString(b), nil
}

func mustPEM(s string) ed25519.PublicKey {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil
	}
	pk, _ := k.(ed25519.PublicKey)
	return pk
}
