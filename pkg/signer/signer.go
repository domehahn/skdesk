// Package signer holds the approver signing keys of skdesk and the DSSE primitives used to sign approvals.
//
// Every signature skdesk makes is Ed25519 over the DSSE pre-authentication encoding PAE(payloadType, payload): the scheme skgate verifies
// (skgate internal/crypto/attestation). The raw Ed25519-over-sha256(payload) signing of the prototype has been removed: no verifier in the chain
// accepts it.
//
// Two key custodies exist:
//
//   - TransitSigner: the private key lives in OpenBao (or Vault) Transit and never enters the skdesk process. This is the only custody accepted in
//     production mode.
//   - FileSigner: an Ed25519 seed in a local file. Non-production only; production mode refuses it (see config.Validate and NewFileSigner).
package signer

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// Custody names where a key is held.
const (
	CustodyTransit = "transit"
	CustodyFile    = "file"
)

// Signer signs messages with one approver key.
type Signer interface {
	// KeyID is the identifier of the key in the verifier's key set (skgate approver_keys). By convention it is the approver's identity as
	// skgate sees it ("jwt:<sub>"), so that skgate's separation-of-duties check (signing key id != requester) is meaningful.
	KeyID() string
	Public() ed25519.PublicKey
	// SignMessage signs msg (the PAE bytes) and returns the 64-byte Ed25519 signature. Implementations verify their own answer.
	SignMessage(msg []byte) ([]byte, error)
	Custody() string
}

// KeyPair is a freshly generated Ed25519 key pair (non-production file keys and tests).
type KeyPair struct {
	PublicKeyHex  string `json:"public_key"`
	PrivateKeyHex string `json:"private_key"`
}

// GenerateKeyPair creates an Ed25519 key pair.
func GenerateKeyPair() (*KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &KeyPair{
		PublicKeyHex:  hex.EncodeToString(pub),
		PrivateKeyHex: hex.EncodeToString(priv),
	}, nil
}

// PAE is the DSSE pre-authentication encoding: "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body (lengths in bytes, decimal).
func PAE(payloadType string, payload []byte) []byte {
	head := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	return append([]byte(head), payload...)
}

// SignDSSE signs PAE(payloadType, payload) with a hex-encoded Ed25519 private key and returns the base64 signature.
func SignDSSE(payloadType string, payload []byte, privateKeyHex string) (string, error) {
	privBytes, err := hex.DecodeString(privateKeyHex)
	if err != nil {
		return "", fmt.Errorf("invalid private key hex: %w", err)
	}
	if len(privBytes) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("invalid private key size: %d", len(privBytes))
	}
	sig := ed25519.Sign(privBytes, PAE(payloadType, payload))
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyDSSE checks a base64 signature over PAE(payloadType, payload) under a hex-encoded Ed25519 public key.
func VerifyDSSE(payloadType string, payload []byte, signatureB64, publicKeyHex string) bool {
	pubBytes, err := hex.DecodeString(publicKeyHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(signatureB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pubBytes, PAE(payloadType, payload), sig)
}

// ErrNoKey is returned when an approver has no signing key configured.
var ErrNoKey = errors.New("signer: no signing key is configured for this approver")
