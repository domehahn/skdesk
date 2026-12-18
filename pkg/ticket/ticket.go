// Package ticket is skdesk's review workflow: intake of review items, approver decisions with separation of duties, the two-person rule,
// issuance of skgate approval v1 DSSE envelopes, and revocation of issued approvals at skgate. Every state change is persisted with its audit
// record in one transaction (package store).
package ticket

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/domehahn/skdesk/pkg/approval"
	"github.com/domehahn/skdesk/pkg/config"
	"github.com/domehahn/skdesk/pkg/signer"
	"github.com/domehahn/skdesk/pkg/skgateclient"
	"github.com/domehahn/skdesk/pkg/store"
)

// Status values of a review item (aliases of the store's).
type Status = string

const (
	StatusPending  = store.StatusPending
	StatusApproved = store.StatusApproved
	StatusRejected = store.StatusRejected
	StatusRevoked  = store.StatusRevoked
)

// ReviewTicket is a review item.
type ReviewTicket = store.Item

// Actor is the authenticated caller of an operation.
type Actor struct {
	Subject  string
	Email    string
	Username string
	Name     string
	Roles    []string
	AuthTime time.Time
	ACR      string
	AMR      []string
	MFA      bool
	// Service marks a machine caller (bearer service token); services never approve, reject or revoke.
	Service bool
}

// Has reports whether the actor holds role.
func (a Actor) Has(role string) bool { return slices.Contains(a.Roles, role) }

func norm(s string) string { return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "jwt:")) }

// identities are every name the actor is known by (for separation-of-duties comparisons).
func (a Actor) identities() []string {
	var out []string
	for _, s := range []string{a.Subject, a.Email, a.Username} {
		if n := norm(s); n != "" {
			out = append(out, n)
		}
	}
	return out
}

func (a Actor) is(name string) bool {
	n := norm(name)
	return n != "" && slices.Contains(a.identities(), n)
}

// Errors.
var (
	ErrForbidden    = errors.New("forbidden")
	ErrInvalid      = errors.New("invalid request")
	ErrConflict     = errors.New("conflict")
	ErrNotFound     = store.ErrNotFound
	ErrStepUp       = errors.New("a fresh multi-factor authentication is required")
	ErrUnavailable  = errors.New("unavailable")
	ErrSoD          = errors.New("separation of duties")
	ErrNoApproverKy = errors.New("no approver key")
)

// Revoker is the skgate revocation endpoint.
type Revoker interface {
	Revoke(ctx context.Context, r skgateclient.Revocation) (skgateclient.Recorded, error)
}

// ApproverKey is one approver's signing key and its published key-set entry.
type ApproverKey struct {
	Subject string
	Signer  signer.Signer
	Trusted approval.TrustedKey
}

// Options configure the service.
type Options struct {
	MaxAuthAge        time.Duration
	TTL               time.Duration
	RequiredApprovals func(environment string) int
	Capabilities      []string // allowed capabilities; empty = any
	Approvers         []ApproverKey
	Revoker           Revoker
}

// Service is the review workflow.
type Service struct {
	st   *store.Store
	opt  Options
	keys map[string]ApproverKey
	mu   sync.Mutex
}

// NewService builds the workflow.
func NewService(st *store.Store, opt Options) (*Service, error) {
	if opt.MaxAuthAge <= 0 || opt.TTL <= 0 || opt.RequiredApprovals == nil {
		return nil, errors.New("ticket: MaxAuthAge, TTL and RequiredApprovals are required")
	}
	s := &Service{st: st, opt: opt, keys: map[string]ApproverKey{}}
	for _, k := range opt.Approvers {
		if k.Signer == nil || k.Subject == "" {
			return nil, errors.New("ticket: approver key without signer or subject")
		}
		if !k.Signer.Public().Equal(mustPEM(k.Trusted.PublicKeyPEM)) || k.Trusted.ID != k.Signer.KeyID() {
			return nil, fmt.Errorf("ticket: the published key of %s does not match its signer", k.Subject)
		}
		s.keys[k.Subject] = k
	}
	return s, nil
}

// KeySet is the approver key set skgate pins.
func (s *Service) KeySet() approval.KeySet {
	ks := approval.KeySet{SchemaVersion: approval.KeySetSchemaVersion, PayloadType: approval.PayloadType, ApproverKeys: []approval.TrustedKey{}}
	subs := make([]string, 0, len(s.keys))
	for sub := range s.keys {
		subs = append(subs, sub)
	}
	sort.Strings(subs)
	for _, sub := range subs {
		ks.ApproverKeys = append(ks.ApproverKeys, s.keys[sub].Trusted)
	}
	return ks
}

// CreateRequest is the intake of a review item.
type CreateRequest struct {
	SubjectDigest    string `json:"subject_digest"`
	TreeDigest       string `json:"tree_digest,omitempty"`
	ArtifactName     string `json:"artifact_name"`
	ArtifactVersion  string `json:"artifact_version,omitempty"`
	Environment      string `json:"environment"`
	Tenant           string `json:"tenant,omitempty"`
	PolicyDigest     string `json:"policy_digest"`
	Capability       string `json:"capability"`
	Author           string `json:"author"`
	Publisher        string `json:"publisher,omitempty"`
	SkgateRequester  string `json:"skgate_requester,omitempty"`
	SkgateDecisionID string `json:"skgate_decision_id,omitempty"`
	Reason           string `json:"reason,omitempty"`
}

func boundedText(s string, max int) bool { return len(s) <= max && !strings.ContainsAny(s, "\x00") }

// Create stores a new PENDING item. The requester is the authenticated caller, never a field of the request.
func (s *Service) Create(ctx context.Context, actor Actor, r CreateRequest) (store.Item, error) {
	if !actor.Has(config.RoleRequester) {
		return store.Item{}, fmt.Errorf("%w: the requester role is required", ErrForbidden)
	}
	var bad []string
	if !approval.ValidDigest(r.SubjectDigest) {
		bad = append(bad, "subject_digest must be sha256:<64 lowercase hex>")
	}
	if r.TreeDigest != "" && !approval.ValidDigest(r.TreeDigest) {
		bad = append(bad, "tree_digest must be sha256:<64 lowercase hex>")
	}
	if !approval.ValidDigest(r.PolicyDigest) {
		bad = append(bad, "policy_digest must be sha256:<64 lowercase hex>")
	}
	if r.Environment == "" || len(r.Environment) > 63 {
		bad = append(bad, "environment is required (at most 63 characters)")
	}
	if r.Capability == "" || len(r.Capability) > 128 {
		bad = append(bad, "capability is required (at most 128 characters)")
	} else if len(s.opt.Capabilities) > 0 && !slices.Contains(s.opt.Capabilities, r.Capability) {
		bad = append(bad, "capability is not one this desk approves")
	}
	if strings.TrimSpace(r.ArtifactName) == "" || strings.TrimSpace(r.Author) == "" {
		bad = append(bad, "artifact_name and author are required")
	}
	for _, f := range []string{r.ArtifactName, r.ArtifactVersion, r.Tenant, r.Author, r.Publisher, r.SkgateRequester, r.SkgateDecisionID} {
		if !boundedText(f, 256) {
			bad = append(bad, "a field is too long")
			break
		}
	}
	if !boundedText(r.Reason, 4096) {
		bad = append(bad, "reason is too long")
	}
	if len(bad) > 0 {
		return store.Item{}, fmt.Errorf("%w: %s", ErrInvalid, strings.Join(bad, "; "))
	}
	id, err := newItemID()
	if err != nil {
		return store.Item{}, err
	}
	var it store.Item
	err = s.st.Update(ctx, func(tx *store.Tx) error {
		now := tx.Now()
		it = store.Item{ID: id, Status: store.StatusPending, SubjectDigest: r.SubjectDigest, TreeDigest: r.TreeDigest, ArtifactName: r.ArtifactName,
			ArtifactVersion: r.ArtifactVersion, Environment: r.Environment, Tenant: r.Tenant, PolicyDigest: r.PolicyDigest, Capability: r.Capability,
			Author: r.Author, Publisher: r.Publisher, Requester: actor.Subject, SkgateRequester: r.SkgateRequester, SkgateDecisionID: r.SkgateDecisionID,
			Reason: r.Reason, RequiredApprovals: s.opt.RequiredApprovals(r.Environment), CreatedAt: now, UpdatedAt: now}
		if err := tx.InsertItem(it); err != nil {
			return err
		}
		return tx.Audit(actor.Subject, "review.created", it.ID, map[string]any{
			"subject_digest": it.SubjectDigest, "tree_digest": it.TreeDigest, "environment": it.Environment, "tenant": it.Tenant,
			"policy_digest": it.PolicyDigest, "capability": it.Capability, "author": it.Author, "publisher": it.Publisher,
			"skgate_requester": it.SkgateRequester, "required_approvals": it.RequiredApprovals})
	})
	return it, err
}

// List returns all items.
func (s *Service) List(ctx context.Context) ([]store.Item, error) {
	var out []store.Item
	err := s.st.View(ctx, func(tx *store.Tx) (err error) { out, err = tx.Items(); return })
	return out, err
}

// Detail is an item with its decisions and approvals.
type Detail struct {
	Item      store.Item       `json:"item"`
	Decisions []store.Decision `json:"decisions"`
	Approvals []store.Approval `json:"approvals"`
}

// Get returns an item with its history.
func (s *Service) Get(ctx context.Context, id string) (Detail, error) {
	var d Detail
	err := s.st.View(ctx, func(tx *store.Tx) (err error) {
		if d.Item, err = tx.Item(id); err != nil {
			return err
		}
		if d.Decisions, err = tx.Decisions(id); err != nil {
			return err
		}
		if d.Approvals, err = tx.Approvals(id); err != nil {
			return err
		}
		for i := range d.Approvals {
			for _, dec := range d.Decisions {
				if dec.Verdict == "approve" && dec.ApprovalID == d.Approvals[i].ApprovalID {
					d.Approvals[i].SignerCount++
				}
			}
		}
		return nil
	})
	return d, err
}

// IssuedApproval returns the released envelope of an item's current approval.
func (s *Service) IssuedApproval(ctx context.Context, itemID string) (store.Approval, error) {
	d, err := s.Get(ctx, itemID)
	if err != nil {
		return store.Approval{}, err
	}
	for i := len(d.Approvals) - 1; i >= 0; i-- {
		if a := d.Approvals[i]; len(a.Envelope) > 0 {
			return a, nil
		}
	}
	return store.Approval{}, ErrNotFound
}

// refuse records a refused operation in the audit log and returns err.
func (s *Service) refuse(ctx context.Context, actor Actor, action, itemID string, err error) error {
	_ = s.st.Update(ctx, func(tx *store.Tx) error {
		return tx.Audit(actor.Subject, action+".refused", itemID, map[string]any{"reason": err.Error()})
	})
	return err
}

// checkHuman enforces: a human session, the role, a multi-factor login, and a fresh authentication.
func (s *Service) checkHuman(actor Actor, roles ...string) error {
	if actor.Service || actor.Subject == "" {
		return fmt.Errorf("%w: only an authenticated human may do this", ErrForbidden)
	}
	ok := false
	for _, r := range roles {
		ok = ok || actor.Has(r)
	}
	if !ok {
		return fmt.Errorf("%w: role %s required", ErrForbidden, strings.Join(roles, " or "))
	}
	if !actor.MFA {
		return fmt.Errorf("%w: the login was not multi-factor (acr/amr)", ErrStepUp)
	}
	now := s.st.Now()
	if actor.AuthTime.IsZero() || now.Sub(actor.AuthTime) > s.opt.MaxAuthAge || actor.AuthTime.After(now.Add(time.Minute)) {
		return fmt.Errorf("%w: the authentication is older than %s", ErrStepUp, s.opt.MaxAuthAge)
	}
	return nil
}

// Approve records the actor's approval. When the item has as many distinct approvers as it requires, the approval envelope (one signature per
// approver, each made with that approver's own key when they approved) is released and the item becomes APPROVED. It returns the item and the
// released approval, if any.
func (s *Service) Approve(ctx context.Context, actor Actor, itemID, comment string) (store.Item, *store.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkHuman(actor, config.RoleApprover); err != nil {
		return store.Item{}, nil, s.refuse(ctx, actor, "review.approve", itemID, err)
	}
	if !boundedText(comment, 4096) {
		return store.Item{}, nil, fmt.Errorf("%w: comment too long", ErrInvalid)
	}
	d, err := s.Get(ctx, itemID)
	if err != nil {
		return store.Item{}, nil, err
	}
	it := d.Item
	if it.Status != store.StatusPending {
		return it, nil, s.refuse(ctx, actor, "review.approve", itemID, fmt.Errorf("%w: the item is %s", ErrConflict, it.Status))
	}
	switch {
	case actor.is(it.Requester) || actor.is(it.SkgateRequester):
		return it, nil, s.refuse(ctx, actor, "review.approve", itemID, fmt.Errorf("%w: the requester cannot approve their own request", ErrSoD))
	case actor.is(it.Author):
		return it, nil, s.refuse(ctx, actor, "review.approve", itemID, fmt.Errorf("%w: the author cannot approve their own change", ErrSoD))
	case actor.is(it.Publisher):
		return it, nil, s.refuse(ctx, actor, "review.approve", itemID, fmt.Errorf("%w: the publisher cannot approve their own release", ErrSoD))
	}
	key, ok := s.keys[actor.Subject]
	if !ok {
		return it, nil, s.refuse(ctx, actor, "review.approve", itemID, fmt.Errorf("%w: %s has no approver key", ErrNoApproverKy, actor.Subject))
	}
	if !key.Trusted.Permits(it.Environment, it.Tenant) {
		return it, nil, s.refuse(ctx, actor, "review.approve", itemID,
			fmt.Errorf("%w: the approver key of %s is not scoped to environment %q / tenant %q", ErrForbidden, actor.Subject, it.Environment, it.Tenant))
	}
	if it.SkgateRequester != "" && key.Trusted.ID == it.SkgateRequester {
		return it, nil, s.refuse(ctx, actor, "review.approve", itemID, fmt.Errorf("%w: the approver key is the skgate requester", ErrSoD))
	}
	now := s.st.Now()

	// the current collecting round, if any and unexpired
	var round *store.Approval
	var expired []store.Approval
	for i := range d.Approvals {
		a := d.Approvals[i]
		if a.Status != store.ApprovalCollecting {
			continue
		}
		if now.Before(a.ExpiresAt.Add(-time.Minute)) {
			round = &a
		} else {
			expired = append(expired, a)
		}
	}
	var signers []string
	if round != nil {
		for _, dec := range d.Decisions {
			if dec.Verdict == "approve" && dec.ApprovalID == round.ApprovalID {
				if actor.is(dec.Actor) {
					return it, nil, s.refuse(ctx, actor, "review.approve", itemID,
						fmt.Errorf("%w: %s already approved; the two-person rule needs a different approver", ErrConflict, actor.Subject))
				}
				signers = append(signers, dec.Actor)
			}
		}
	}
	newRound := round == nil
	if newRound {
		aid, err := approval.NewApprovalID(it.ID)
		if err != nil {
			return it, nil, err
		}
		raw, err := approval.Marshal(approval.Payload{ApprovalID: aid, SubjectDigest: it.SubjectDigest, Environment: it.Environment,
			Capability: it.Capability, PolicyDigest: it.PolicyDigest, ApprovedAt: now, ExpiresAt: now.Add(s.opt.TTL)})
		if err != nil {
			return it, nil, err
		}
		dig, _ := approval.Digest(approval.Envelope{Payload: b64(raw)})
		p, _ := approval.UnmarshalPayload(raw)
		round = &store.Approval{ApprovalID: aid, ItemID: it.ID, Payload: raw, Digest: dig, Status: store.ApprovalCollecting,
			ApprovedAt: p.ApprovedAt, ExpiresAt: p.ExpiresAt}
	}
	sig, err := approval.SignOne(round.Payload, key.Signer)
	if err != nil {
		return it, nil, s.refuse(ctx, actor, "review.approve", itemID, fmt.Errorf("%w: signing failed: %v", ErrUnavailable, err))
	}
	signers = append(signers, actor.Subject)
	var released *store.Approval
	if len(signers) >= it.RequiredApprovals {
		env, err := s.assemble(d, *round, actor, sig)
		if err != nil {
			return it, nil, s.refuse(ctx, actor, "review.approve", itemID, err)
		}
		round.Envelope = env
		round.Status = store.ApprovalIssued
		released = round
	}
	err = s.st.Update(ctx, func(tx *store.Tx) error {
		cur, err := tx.Item(itemID)
		if err != nil {
			return err
		}
		if cur.Status != store.StatusPending {
			return fmt.Errorf("%w: the item changed concurrently", ErrConflict)
		}
		for _, a := range expired {
			a.Status = store.ApprovalExpiredUnissued
			if err := tx.UpdateApproval(a); err != nil {
				return err
			}
			if err := tx.Audit("skdesk", "approval.round_expired", itemID, map[string]any{"approval_id": a.ApprovalID}); err != nil {
				return err
			}
		}
		if newRound {
			env := round.Envelope
			st := round.Status
			round.Envelope, round.Status = nil, store.ApprovalCollecting
			if err := tx.InsertApproval(*round); err != nil {
				return err
			}
			round.Envelope, round.Status = env, st
		}
		if err := tx.InsertDecision(store.Decision{ItemID: itemID, ApprovalID: round.ApprovalID, Actor: actor.Subject, Verdict: "approve",
			Comment: comment, KeyID: sig.KeyID, Signature: sig.Sig, AuthTime: actor.AuthTime, ACR: actor.ACR, AMR: strings.Join(actor.AMR, " ")}); err != nil {
			return err
		}
		if err := tx.Audit(actor.Subject, "review.approved", itemID, map[string]any{"approval_id": round.ApprovalID, "approval_digest": round.Digest,
			"key_id": sig.KeyID, "approvers": len(signers), "required": it.RequiredApprovals, "acr": actor.ACR, "amr": actor.AMR,
			"auth_time": actor.AuthTime.UTC().Format(time.RFC3339)}); err != nil {
			return err
		}
		if released != nil {
			if err := tx.UpdateApproval(*released); err != nil {
				return err
			}
			if err := tx.SetItemStatus(itemID, store.StatusApproved); err != nil {
				return err
			}
			if err := tx.Audit(actor.Subject, "approval.issued", itemID, map[string]any{"approval_id": released.ApprovalID,
				"approval_digest": released.Digest, "approvers": signers, "expires_at": released.ExpiresAt.Format(time.RFC3339),
				"subject_digest": it.SubjectDigest, "tree_digest": it.TreeDigest, "environment": it.Environment, "tenant": it.Tenant,
				"policy_digest": it.PolicyDigest, "capability": it.Capability}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return it, nil, err
	}
	d2, err := s.Get(ctx, itemID)
	return d2.Item, released, err
}

// assemble builds the envelope of a round from the stored signatures plus the new one and checks it with the skgate verifier port.
func (s *Service) assemble(d Detail, round store.Approval, actor Actor, newSig approval.Signature) ([]byte, error) {
	env := approval.Envelope{PayloadType: approval.PayloadType, Payload: b64(round.Payload)}
	var trusted []approval.TrustedKey
	for _, dec := range d.Decisions {
		if dec.Verdict == "approve" && dec.ApprovalID == round.ApprovalID {
			env.Signatures = append(env.Signatures, approval.Signature{KeyID: dec.KeyID, Sig: dec.Signature})
			if k, ok := s.keys[dec.Actor]; ok {
				trusted = append(trusted, k.Trusted)
			}
		}
	}
	env.Signatures = append(env.Signatures, newSig)
	trusted = append(trusted, s.keys[actor.Subject].Trusted)
	requester := d.Item.SkgateRequester
	if requester == "" {
		requester = "skdesk:self-check"
	}
	// every signature must verify on its own (a lost or corrupted earlier signature must not hide behind a good one)
	for _, sg := range env.Signatures {
		one := env
		one.Signatures = []approval.Signature{sg}
		if _, err := approval.Verify(one, trusted, approval.Expect{PolicyDigest: d.Item.PolicyDigest, SubjectDigest: d.Item.SubjectDigest,
			Environment: d.Item.Environment, Tenant: d.Item.Tenant, Capability: d.Item.Capability, Requester: requester}, s.st.Now()); err != nil {
			return nil, fmt.Errorf("%w: the assembled approval does not verify as skgate would: %v", ErrUnavailable, err)
		}
	}
	return approval.MarshalEnvelope(env)
}

// Reject records a rejection; the item becomes REJECTED and no approval is released for it.
func (s *Service) Reject(ctx context.Context, actor Actor, itemID, reason string) (store.Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkHuman(actor, config.RoleApprover); err != nil {
		return store.Item{}, s.refuse(ctx, actor, "review.reject", itemID, err)
	}
	if strings.TrimSpace(reason) == "" || !boundedText(reason, 4096) {
		return store.Item{}, fmt.Errorf("%w: a reason is required", ErrInvalid)
	}
	var it store.Item
	err := s.st.Update(ctx, func(tx *store.Tx) error {
		var err error
		if it, err = tx.Item(itemID); err != nil {
			return err
		}
		if it.Status != store.StatusPending {
			return fmt.Errorf("%w: the item is %s", ErrConflict, it.Status)
		}
		aps, err := tx.Approvals(itemID)
		if err != nil {
			return err
		}
		for _, a := range aps {
			if a.Status == store.ApprovalCollecting {
				a.Status = store.ApprovalExpiredUnissued
				if err := tx.UpdateApproval(a); err != nil {
					return err
				}
			}
		}
		if err := tx.InsertDecision(store.Decision{ItemID: itemID, Actor: actor.Subject, Verdict: "reject", Comment: reason, AuthTime: actor.AuthTime,
			ACR: actor.ACR, AMR: strings.Join(actor.AMR, " ")}); err != nil {
			return err
		}
		if err := tx.SetItemStatus(itemID, store.StatusRejected); err != nil {
			return err
		}
		it.Status = store.StatusRejected
		return tx.Audit(actor.Subject, "review.rejected", itemID, map[string]any{"reason": reason})
	})
	if errors.Is(err, ErrConflict) {
		return it, s.refuse(ctx, actor, "review.reject", itemID, err)
	}
	return it, err
}

// RequestRevocation revokes an issued approval at skgate ("approval:<digest>"). It is recorded as requested before skgate is called, so a
// crash in between leaves a visible revocation-requested record, and as revoked or revocation-failed after.
func (s *Service) RequestRevocation(ctx context.Context, actor Actor, approvalID, reason string) (store.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkHuman(actor, config.RoleApprover, config.RoleAdmin); err != nil {
		return store.Approval{}, s.refuse(ctx, actor, "approval.revoke", "", err)
	}
	if strings.TrimSpace(reason) == "" || !boundedText(reason, 512) {
		return store.Approval{}, fmt.Errorf("%w: a reason (at most 512 characters) is required", ErrInvalid)
	}
	if s.opt.Revoker == nil {
		return store.Approval{}, fmt.Errorf("%w: no skgate is configured for revocations", ErrUnavailable)
	}
	var a store.Approval
	var it store.Item
	err := s.st.Update(ctx, func(tx *store.Tx) error {
		var err error
		if a, err = tx.Approval(approvalID); err != nil {
			return err
		}
		if a.Status != store.ApprovalIssued && a.Status != store.ApprovalRevocationFailed && a.Status != store.ApprovalRevocationRequested {
			return fmt.Errorf("%w: the approval is %s", ErrConflict, a.Status)
		}
		if it, err = tx.Item(a.ItemID); err != nil {
			return err
		}
		a.Status, a.RevokedBy, a.RevokeNote = store.ApprovalRevocationRequested, actor.Subject, reason
		if err := tx.UpdateApproval(a); err != nil {
			return err
		}
		return tx.Audit(actor.Subject, "approval.revocation_requested", a.ItemID, map[string]any{"approval_id": a.ApprovalID,
			"revocation_id": approval.RevocationPrefix + a.Digest, "reason": reason, "acr": actor.ACR, "auth_time": actor.AuthTime.UTC().Format(time.RFC3339)})
	})
	if err != nil {
		if errors.Is(err, ErrConflict) {
			return a, s.refuse(ctx, actor, "approval.revoke", a.ItemID, err)
		}
		return a, err
	}
	rec, rerr := s.opt.Revoker.Revoke(ctx, skgateclient.Revocation{Digest: approval.RevocationPrefix + a.Digest, Environment: it.Environment,
		Tenant: it.Tenant, Reason: truncate("skdesk: revoked by "+actor.Subject+": "+reason, 1024)})
	err = s.st.Update(ctx, func(tx *store.Tx) error {
		if rerr != nil {
			a.Status = store.ApprovalRevocationFailed
			if err := tx.UpdateApproval(a); err != nil {
				return err
			}
			return tx.Audit(actor.Subject, "approval.revocation_failed", a.ItemID, map[string]any{"approval_id": a.ApprovalID, "error": rerr.Error()})
		}
		a.Status = store.ApprovalRevoked
		if err := tx.UpdateApproval(a); err != nil {
			return err
		}
		if err := tx.SetItemStatus(a.ItemID, store.StatusRevoked); err != nil {
			return err
		}
		return tx.Audit(actor.Subject, "approval.revoked", a.ItemID, map[string]any{"approval_id": a.ApprovalID,
			"revocation_id": approval.RevocationPrefix + a.Digest, "skgate_revocation_id": rec.ID, "skgate_revoked_by": rec.RevokedBy})
	})
	if err != nil {
		return a, err
	}
	if rerr != nil {
		return a, fmt.Errorf("%w: %v", ErrUnavailable, rerr)
	}
	return a, nil
}

// RecordLogin audits a login or a refused login.
func (s *Service) RecordLogin(ctx context.Context, subject, action string, details map[string]any) {
	_ = s.st.Update(ctx, func(tx *store.Tx) error { return tx.Audit(subject, action, "", details) })
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
