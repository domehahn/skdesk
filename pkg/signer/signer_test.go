package signer_test

import (
	"testing"

	"github.com/domehahn/skdesk/pkg/signer"
)

// TestSigner was a round trip of the prototype's raw Ed25519-over-sha256(payload) signing. That scheme was removed (no verifier in the chain
// accepts it); the test now makes the same round trip and tamper check with the DSSE PAE signing skdesk uses for approvals.
func TestSigner(t *testing.T) {
	kp, err := signer.GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed to generate keypair: %v", err)
	}

	const typ = "application/vnd.skgate.approval.v1+json"
	payload := []byte("approval_ticket_12345")
	sig, err := signer.SignDSSE(typ, payload, kp.PrivateKeyHex)
	if err != nil {
		t.Fatalf("failed to sign payload: %v", err)
	}

	valid := signer.VerifyDSSE(typ, payload, sig, kp.PublicKeyHex)
	if !valid {
		t.Errorf("expected signature to be valid")
	}

	invalid := signer.VerifyDSSE(typ, []byte("tampered"), sig, kp.PublicKeyHex)
	if invalid {
		t.Errorf("expected signature verification to fail on tampered payload")
	}
	if signer.VerifyDSSE("application/vnd.other+json", payload, sig, kp.PublicKeyHex) {
		t.Errorf("expected signature verification to fail under another payloadType")
	}
}
