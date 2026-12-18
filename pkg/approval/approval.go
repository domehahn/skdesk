// Package approval builds, signs and checks the approvals skdesk issues: DSSE envelopes of payloadType
// "application/vnd.skgate.approval.v1+json" whose payload is exactly skgate's ApprovalPayload (skgate internal/admission/approval.go, mirrored by
// skillspec schemas/skgate-approval-v1.schema.json, vendored and pinned in schema/).
//
// What the signed payload binds (and what skgate checks): subject_digest (the package digest, else the artifact digest), environment,
// capability, policy_digest, approved_at and expires_at. The approver is the signing key (key id "jwt:<sub>"), never a name in the payload.
// The tenant is bound through the approver key's scope (scope.tenants in the key set skgate pins); the payload has no tenant member and skgate
// refuses unknown members. The tree digest is likewise not a member of approval v1: skdesk records it with the review item and the audit log,
// and skgate binds the tree digest in its own decision.
package approval

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/domehahn/skdesk/pkg/signer"
)

// PayloadType is the DSSE payloadType of a skgate approval (skgate admission.ApprovalPayloadType).
const PayloadType = "application/vnd.skgate.approval.v1+json"

// RevocationPrefix is skgate's revocation-ledger prefix of an approval: "approval:<Digest>".
const RevocationPrefix = "approval:"

// ReviewCapability is the capability skgate requires to accept a skil REVIEW verdict (skgate policy.ReviewApprovalCapability).
const ReviewCapability = "accept-review-verdict"

// Payload mirrors skgate's ApprovalPayload field for field (same JSON names, same order).
type Payload struct {
	ApprovalID    string    `json:"approval_id"`
	SubjectDigest string    `json:"subject_digest"`
	Environment   string    `json:"environment"`
	Capability    string    `json:"capability"`
	PolicyDigest  string    `json:"policy_digest"`
	ApprovedAt    time.Time `json:"approved_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// Signature is one DSSE signature.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Envelope is a DSSE envelope (field names as skgate's attestation.DSSEEnvelope).
type Envelope struct {
	Payload     string      `json:"payload"`
	PayloadType string      `json:"payloadType"`
	Signatures  []Signature `json:"signatures"`
}

var (
	digestRE     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	approvalIDRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

// ValidDigest reports whether d is "sha256:<64 lowercase hex>".
func ValidDigest(d string) bool { return digestRE.MatchString(d) }

// NewApprovalID returns "skdesk:<item id>:<random>" (schema pattern ^[A-Za-z0-9._:-]+$, at most 128 characters).
func NewApprovalID(itemID string) (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := "skdesk:" + itemID + ":" + hex.EncodeToString(b)
	if !approvalIDRE.MatchString(id) {
		return "", fmt.Errorf("approval id %q does not fit the schema", id)
	}
	return id, nil
}

// Marshal encodes the payload exactly as signed: compact JSON, times in UTC with second precision (RFC 3339 "Z"), validated against the vendored
// skillspec schema. The bytes returned are the DSSE payload.
func Marshal(p Payload) ([]byte, error) {
	p.ApprovedAt = p.ApprovedAt.UTC().Truncate(time.Second)
	p.ExpiresAt = p.ExpiresAt.UTC().Truncate(time.Second)
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if err := ValidatePayload(raw); err != nil {
		return nil, err
	}
	if !p.ApprovedAt.Before(p.ExpiresAt) {
		return nil, errors.New("approval: expires_at must be after approved_at")
	}
	return raw, nil
}

// Sign signs the payload bytes with each signer (one signature per signer, in order). Every signature is verified locally before it is used.
func Sign(raw []byte, signers ...signer.Signer) (Envelope, error) {
	if len(signers) == 0 {
		return Envelope{}, errors.New("approval: no signer")
	}
	env := Envelope{PayloadType: PayloadType, Payload: base64.StdEncoding.EncodeToString(raw)}
	for _, s := range signers {
		sig, err := SignOne(raw, s)
		if err != nil {
			return Envelope{}, err
		}
		env.Signatures = append(env.Signatures, sig)
	}
	return env, nil
}

// SignOne makes one DSSE signature over raw with s.
func SignOne(raw []byte, s signer.Signer) (Signature, error) {
	pae := signer.PAE(PayloadType, raw)
	sig, err := s.SignMessage(pae)
	if err != nil {
		return Signature{}, fmt.Errorf("approval: signing with %s: %w", s.KeyID(), err)
	}
	if len(sig) != 64 || !verifyEd25519(s.Public(), pae, sig) {
		return Signature{}, fmt.Errorf("approval: the signature of %s does not verify", s.KeyID())
	}
	return Signature{KeyID: s.KeyID(), Sig: base64.StdEncoding.EncodeToString(sig)}, nil
}

// Digest is skgate's ApprovalDigest: "sha256:<hex>" of the DSSE payload bytes (not the envelope, so re-signing does not change it).
func Digest(env Envelope) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return "", fmt.Errorf("approval payload is not base64: %w", err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// MarshalEnvelope encodes an envelope as compact JSON.
func MarshalEnvelope(env Envelope) ([]byte, error) { return json.Marshal(env) }

// UnmarshalEnvelope decodes an envelope strictly.
func UnmarshalEnvelope(b []byte) (Envelope, error) {
	var env Envelope
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return Envelope{}, err
	}
	return env, nil
}

// UnmarshalPayload decodes payload bytes strictly (unknown members and duplicate keys refused).
func UnmarshalPayload(raw []byte) (Payload, error) {
	if err := RejectDuplicateKeys(raw); err != nil {
		return Payload{}, err
	}
	var p Payload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Payload{}, err
	}
	return p, nil
}
