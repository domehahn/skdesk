package approval

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Expect is what an approval must be bound to (the arguments of skgate verifyApproval).
type Expect struct {
	PolicyDigest  string
	SubjectDigest string
	Environment   string
	Tenant        string
	Capability    string
	Requester     string // skgate principal of the evaluate call ("jwt:<sub>" or "token:<fp>")
}

// ClockSkew is skgate's evidenceClockSkew, applied to approved_at.
const ClockSkew = 5 * time.Minute

// Verify is a faithful port of skgate's verifyApproval (internal/admission/approval.go at the pinned commit) together with the
// VerifyDSSEFor/VerifyDSSE steps it relies on, restricted to Ed25519 approver keys. skdesk runs it on every approval it issues before releasing it
// (self-check); the tests additionally run skgate's own code on skdesk output (crosscheck_test.go). It returns the approver key id that signed.
func Verify(env Envelope, trusted []TrustedKey, want Expect, now time.Time) (string, error) {
	if want.Requester == "" {
		return "", errors.New("the requester is unknown, so separation of duties cannot be checked")
	}
	var keys []TrustedKey
	for _, k := range trusted {
		if k.Permits(want.Environment, want.Tenant) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return "", fmt.Errorf("no trusted key with purpose %q is configured for this environment/tenant", PurposeApprover)
	}
	keyID, payload, err := verifyDSSE(env, keys, now)
	if err != nil {
		return "", err
	}
	if err := RejectDuplicateKeys(payload); err != nil {
		return "", err
	}
	var ap Payload
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ap); err != nil {
		return "", fmt.Errorf("approval payload: %w", err)
	}
	var bad string
	switch {
	case ap.ApprovalID == "":
		bad = "approval has no approval_id"
	case ap.SubjectDigest != want.SubjectDigest:
		bad = "approval is for another artifact digest"
	case ap.Environment == "" || ap.Environment != want.Environment:
		bad = "approval is not bound to this environment"
	case ap.Capability != want.Capability:
		bad = "approval is for another capability"
	case ap.PolicyDigest == "" || ap.PolicyDigest != want.PolicyDigest:
		bad = "approval was granted under another policy"
	case ap.ExpiresAt.IsZero() || !now.Before(ap.ExpiresAt):
		bad = "approval is expired or has no expiry"
	case ap.ApprovedAt.IsZero() || ap.ApprovedAt.After(now.Add(ClockSkew)) || !ap.ApprovedAt.Before(ap.ExpiresAt):
		bad = "approval has an invalid approved_at"
	case keyID == want.Requester:
		bad = "the approver is the requester: separation of duties"
	}
	if bad != "" {
		return "", errors.New(bad)
	}
	return keyID, nil
}

func decodeBase64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("whitespace in base64")
	}
	if b, err := base64.StdEncoding.Strict().DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.Strict().DecodeString(s)
}

func activeAt(k TrustedKey, now time.Time) (bool, error) {
	for _, b := range []struct {
		v     string
		after bool
	}{{k.NotBefore, false}, {k.NotAfter, true}} {
		if b.v == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, b.v)
		if err != nil {
			return false, fmt.Errorf("trusted key %q: invalid validity bound %q", k.ID, b.v)
		}
		if (b.after && now.After(t)) || (!b.after && now.Before(t)) {
			return false, nil
		}
	}
	return true, nil
}

// verifyDSSE is skgate's VerifyDSSE with threshold 1: payloadType exact, 1..16 signatures, signatures tried only against the trusted key their keyid
// names, keys outside their validity window unused. It returns the lowest verified key id and the payload.
func verifyDSSE(env Envelope, trusted []TrustedKey, now time.Time) (string, []byte, error) {
	if env.PayloadType != PayloadType {
		return "", nil, fmt.Errorf("dsse payloadType %q is not the expected %q", env.PayloadType, PayloadType)
	}
	if len(env.Signatures) == 0 || len(env.Signatures) > 16 {
		return "", nil, errors.New("dsse envelope must contain between 1 and 16 signatures")
	}
	if len(trusted) == 0 || len(trusted) > 64 {
		return "", nil, errors.New("no trusted dsse keys are configured (or too many)")
	}
	if len(env.Payload) > 1<<20 {
		return "", nil, errors.New("dsse payload is too large")
	}
	payload, err := decodeBase64(env.Payload)
	if err != nil {
		return "", nil, errors.New("dsse payload is not canonical base64")
	}
	pae := PAE(env.PayloadType, payload)
	pubs := make([]ed25519.PublicKey, len(trusted))
	active := make([]bool, len(trusted))
	for i, k := range trusted {
		if k.Algorithm != AlgEd25519 {
			return "", nil, fmt.Errorf("trusted key %q: unsupported DSSE algorithm %q", k.ID, k.Algorithm)
		}
		if pubs[i], err = parseEd25519PEM(k.PublicKeyPEM); err != nil {
			return "", nil, fmt.Errorf("trusted key %q: %w", k.ID, err)
		}
		if active[i], err = activeAt(k, now); err != nil {
			return "", nil, err
		}
	}
	verified := map[string]string{}
	for _, se := range env.Signatures {
		sig, err := decodeBase64(se.Sig)
		if err != nil {
			continue
		}
		for i, k := range trusted {
			if !active[i] || (se.KeyID != "" && se.KeyID != k.ID) {
				continue
			}
			if verifyEd25519(pubs[i], pae, sig) {
				der, _ := x509.MarshalPKIXPublicKey(pubs[i])
				verified[string(der)] = k.ID
			}
		}
	}
	if len(verified) < 1 {
		return "", nil, fmt.Errorf("%d distinct trusted signature(s) verified, 1 required", len(verified))
	}
	var ids []string
	for _, id := range verified {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids[0], payload, nil
}

// PAE is the DSSE pre-authentication encoding.
func PAE(payloadType string, payload []byte) []byte {
	head := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	return append([]byte(head), payload...)
}

func verifyEd25519(pub ed25519.PublicKey, msg, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, msg, sig)
}
