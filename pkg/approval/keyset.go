package approval

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// Key purpose and algorithm as skgate names them (skgate internal/crypto/attestation).
const (
	PurposeApprover = "approver"
	AlgEd25519      = "ed25519"
)

// KeyScope restricts a key (skgate attestation.KeyScope).
type KeyScope struct {
	Environments       []string `json:"environments,omitempty"`
	Tenants            []string `json:"tenants,omitempty"`
	ArtifactNamespaces []string `json:"artifact_namespaces,omitempty"`
}

// TrustedKey is one approver key in the shape skgate pins it (skgate attestation.TrustedKey): it can be pasted into a skgate policy's
// capabilities.approver_keys or a trust-registry bundle's approver_keys unchanged.
type TrustedKey struct {
	ID           string    `json:"id"`
	Algorithm    string    `json:"algorithm"`
	PublicKeyPEM string    `json:"public_key_pem"`
	NotBefore    string    `json:"not_before,omitempty"`
	NotAfter     string    `json:"not_after,omitempty"`
	Purpose      string    `json:"purpose"`
	Scope        *KeyScope `json:"scope,omitempty"`
}

// KeySet is what skdesk publishes for skgate (GET /api/v1/keyset, `skdesk keyset`).
type KeySet struct {
	SchemaVersion string       `json:"schema_version"`
	PayloadType   string       `json:"payload_type"`
	ApproverKeys  []TrustedKey `json:"approver_keys"`
}

// KeySetSchemaVersion identifies the key-set document.
const KeySetSchemaVersion = "skdesk.approver-keyset/v1"

// PublicKeyPEM encodes an Ed25519 public key as a PKIX PEM block.
func PublicKeyPEM(pub ed25519.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// NewTrustedKey makes the key-set entry of one approver key.
func NewTrustedKey(id string, pub ed25519.PublicKey, scope *KeyScope, notBefore, notAfter string) (TrustedKey, error) {
	if strings.TrimSpace(id) == "" {
		return TrustedKey{}, errors.New("keyset: empty key id")
	}
	p, err := PublicKeyPEM(pub)
	if err != nil {
		return TrustedKey{}, err
	}
	return TrustedKey{ID: id, Algorithm: AlgEd25519, PublicKeyPEM: p, NotBefore: notBefore, NotAfter: notAfter, Purpose: PurposeApprover, Scope: scope}, nil
}

func parseEd25519PEM(s string) (ed25519.PublicKey, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, errors.New("invalid PEM data")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pk, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not an ed25519 key")
	}
	return pk, nil
}

func inList(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Permits mirrors skgate TrustedKey.permits for the pre-verification filter (purpose, environment, tenant).
func (k TrustedKey) Permits(environment, tenant string) bool {
	if k.Purpose != PurposeApprover {
		return false
	}
	if k.Scope == nil {
		return true
	}
	if len(k.Scope.Environments) > 0 && !inList(k.Scope.Environments, environment) {
		return false
	}
	if len(k.Scope.Tenants) > 0 && !inList(k.Scope.Tenants, tenant) {
		return false
	}
	return true
}
