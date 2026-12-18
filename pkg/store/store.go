// Package store is skdesk's durable state: review items, approver decisions, issued approvals, sessions and an append-only, hash-chained audit
// log, in one SQLite database (pure Go driver, no cgo). Every state change and its audit entry are written in the same transaction, so a crash
// can never leave a change without its audit record or the reverse. The database is the only state: a restart loses nothing but in-flight
// requests.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// ErrNotFound is returned for a missing row.
var ErrNotFound = errors.New("store: not found")

// Item statuses.
const (
	StatusPending  = "PENDING"
	StatusApproved = "APPROVED"
	StatusRejected = "REJECTED"
	StatusRevoked  = "REVOKED"
)

// Approval statuses.
const (
	ApprovalCollecting          = "collecting" // signed by fewer approvers than required; never released
	ApprovalIssued              = "issued"
	ApprovalExpiredUnissued     = "expired-unissued"
	ApprovalRevocationRequested = "revocation-requested"
	ApprovalRevoked             = "revoked"
	ApprovalRevocationFailed    = "revocation-failed"
)

// Item is one review item: a request for a human approval of a capability for one artifact in one environment and tenant.
type Item struct {
	ID                string    `json:"id"`
	Status            string    `json:"status"`
	SubjectDigest     string    `json:"subject_digest"`
	TreeDigest        string    `json:"tree_digest,omitempty"`
	ArtifactName      string    `json:"artifact_name"`
	ArtifactVersion   string    `json:"artifact_version,omitempty"`
	Environment       string    `json:"environment"`
	Tenant            string    `json:"tenant,omitempty"`
	PolicyDigest      string    `json:"policy_digest"`
	Capability        string    `json:"capability"`
	Author            string    `json:"author"`
	Publisher         string    `json:"publisher,omitempty"`
	Requester         string    `json:"requester"`
	SkgateRequester   string    `json:"skgate_requester,omitempty"`
	SkgateDecisionID  string    `json:"skgate_decision_id,omitempty"`
	Reason            string    `json:"reason,omitempty"`
	RequiredApprovals int       `json:"required_approvals"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// Decision is one approver's act on an item.
type Decision struct {
	ID         int64     `json:"id"`
	ItemID     string    `json:"item_id"`
	ApprovalID string    `json:"approval_id,omitempty"`
	Actor      string    `json:"actor"`
	Verdict    string    `json:"verdict"` // approve | reject
	Comment    string    `json:"comment,omitempty"`
	KeyID      string    `json:"key_id,omitempty"`
	Signature  string    `json:"signature,omitempty"`
	AuthTime   time.Time `json:"auth_time"`
	ACR        string    `json:"acr,omitempty"`
	AMR        string    `json:"amr,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// Approval is one approval payload and, once enough approvers signed, its released envelope.
type Approval struct {
	ApprovalID  string    `json:"approval_id"`
	ItemID      string    `json:"item_id"`
	Payload     []byte    `json:"-"`
	Digest      string    `json:"approval_digest"`
	Envelope    []byte    `json:"-"`
	Status      string    `json:"status"`
	ApprovedAt  time.Time `json:"approved_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	RevokedBy   string    `json:"revoked_by,omitempty"`
	RevokeNote  string    `json:"revoke_note,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	SignerCount int       `json:"signer_count"`
}

// Session is a logged-in human.
type Session struct {
	IDHash    string
	Subject   string
	Email     string
	Name      string
	Username  string
	Groups    []string
	Roles     []string
	AuthTime  time.Time
	ACR       string
	AMR       []string
	MFA       bool
	CSRF      string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// LoginState is a pending OIDC authorization request.
type LoginState struct {
	StateHash    string
	CodeVerifier string
	Nonce        string
	ReturnTo     string
	CreatedAt    time.Time
}

// Store is the database.
type Store struct {
	db  *sql.DB
	now func() time.Time
}

const schemaVersion = 1

var migrations = []string{
	`CREATE TABLE IF NOT EXISTS review_items (
		id TEXT PRIMARY KEY,
		status TEXT NOT NULL,
		subject_digest TEXT NOT NULL,
		tree_digest TEXT NOT NULL DEFAULT '',
		artifact_name TEXT NOT NULL,
		artifact_version TEXT NOT NULL DEFAULT '',
		environment TEXT NOT NULL,
		tenant TEXT NOT NULL DEFAULT '',
		policy_digest TEXT NOT NULL,
		capability TEXT NOT NULL,
		author TEXT NOT NULL,
		publisher TEXT NOT NULL DEFAULT '',
		requester TEXT NOT NULL,
		skgate_requester TEXT NOT NULL DEFAULT '',
		skgate_decision_id TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		required_approvals INTEGER NOT NULL,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS approvals (
		approval_id TEXT PRIMARY KEY,
		item_id TEXT NOT NULL REFERENCES review_items(id),
		payload BLOB NOT NULL,
		digest TEXT NOT NULL UNIQUE,
		envelope BLOB,
		status TEXT NOT NULL,
		approved_at TEXT NOT NULL,
		expires_at TEXT NOT NULL,
		revoked_by TEXT NOT NULL DEFAULT '',
		revoke_note TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS decisions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		item_id TEXT NOT NULL REFERENCES review_items(id),
		approval_id TEXT NOT NULL DEFAULT '',
		actor TEXT NOT NULL,
		verdict TEXT NOT NULL CHECK (verdict IN ('approve','reject')),
		comment TEXT NOT NULL DEFAULT '',
		key_id TEXT NOT NULL DEFAULT '',
		signature TEXT NOT NULL DEFAULT '',
		auth_time TEXT NOT NULL,
		acr TEXT NOT NULL DEFAULT '',
		amr TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS decisions_one_per_round ON decisions(item_id, approval_id, actor) WHERE verdict = 'approve'`,
	`CREATE TABLE IF NOT EXISTS audit (
		seq INTEGER PRIMARY KEY,
		ts TEXT NOT NULL,
		actor TEXT NOT NULL,
		action TEXT NOT NULL,
		item_id TEXT NOT NULL DEFAULT '',
		details TEXT NOT NULL,
		prev_hash TEXT NOT NULL,
		hash TEXT NOT NULL
	)`,
	`CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END`,
	`CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END`,
	`CREATE TABLE IF NOT EXISTS sessions (
		id_hash TEXT PRIMARY KEY,
		subject TEXT NOT NULL,
		email TEXT NOT NULL DEFAULT '',
		name TEXT NOT NULL DEFAULT '',
		username TEXT NOT NULL DEFAULT '',
		groups_json TEXT NOT NULL,
		roles_json TEXT NOT NULL,
		auth_time TEXT NOT NULL,
		acr TEXT NOT NULL DEFAULT '',
		amr_json TEXT NOT NULL,
		mfa INTEGER NOT NULL,
		csrf TEXT NOT NULL,
		created_at TEXT NOT NULL,
		expires_at TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS login_states (
		state_hash TEXT PRIMARY KEY,
		code_verifier TEXT NOT NULL,
		nonce TEXT NOT NULL,
		return_to TEXT NOT NULL,
		created_at TEXT NOT NULL
	)`,
}

// Open opens (and creates or migrates) the database at path. ":memory:" is refused: skdesk state must survive a restart.
func Open(path string) (*Store, error) {
	if path == "" || path == ":memory:" || strings.HasPrefix(path, "file::memory:") {
		return nil, errors.New("store: a database file path is required (in-memory state is not restart-safe)")
	}
	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// one connection: every write is serialised; a transaction never waits for another connection of this process
	db.SetMaxOpenConns(1)
	s := &Store{db: db, now: func() time.Time { return time.Now().UTC() }}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// SetClock replaces the clock (tests).
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// Now is the store clock.
func (s *Store) Now() time.Time { return s.now().UTC() }

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the handle (tests that tamper with the database).
func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) migrate() error {
	var v int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	if v > schemaVersion {
		return fmt.Errorf("store: database schema version %d is newer than this skdesk (%d)", v, schemaVersion)
	}
	for _, m := range migrations {
		if _, err := s.db.Exec(m); err != nil {
			return fmt.Errorf("store: migrate: %w", err)
		}
	}
	_, err := s.db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, schemaVersion))
	return err
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTS(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// Tx is one write transaction.
type Tx struct {
	tx  *sql.Tx
	ctx context.Context
	now time.Time
}

// Update runs fn in one transaction and commits it when fn returns nil.
func (s *Store) Update(ctx context.Context, fn func(*Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	t := &Tx{tx: tx, ctx: ctx, now: s.Now()}
	if err := fn(t); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// View runs fn in a transaction that is always rolled back.
func (s *Store) View(ctx context.Context, fn func(*Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(&Tx{tx: tx, ctx: ctx, now: s.Now()})
}

// Now is the transaction's clock.
func (t *Tx) Now() time.Time { return t.now }

const itemCols = `id, status, subject_digest, tree_digest, artifact_name, artifact_version, environment, tenant, policy_digest, capability,
	author, publisher, requester, skgate_requester, skgate_decision_id, reason, required_approvals, created_at, updated_at`

type scanner interface{ Scan(...any) error }

func scanItem(r scanner) (Item, error) {
	var it Item
	var c, u string
	err := r.Scan(&it.ID, &it.Status, &it.SubjectDigest, &it.TreeDigest, &it.ArtifactName, &it.ArtifactVersion, &it.Environment, &it.Tenant,
		&it.PolicyDigest, &it.Capability, &it.Author, &it.Publisher, &it.Requester, &it.SkgateRequester, &it.SkgateDecisionID, &it.Reason,
		&it.RequiredApprovals, &c, &u)
	if errors.Is(err, sql.ErrNoRows) {
		return Item{}, ErrNotFound
	}
	it.CreatedAt, it.UpdatedAt = parseTS(c), parseTS(u)
	return it, err
}

// InsertItem stores a new item.
func (t *Tx) InsertItem(it Item) error {
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO review_items (`+itemCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		it.ID, it.Status, it.SubjectDigest, it.TreeDigest, it.ArtifactName, it.ArtifactVersion, it.Environment, it.Tenant, it.PolicyDigest,
		it.Capability, it.Author, it.Publisher, it.Requester, it.SkgateRequester, it.SkgateDecisionID, it.Reason, it.RequiredApprovals,
		ts(it.CreatedAt), ts(it.UpdatedAt))
	return err
}

// Item reads one item.
func (t *Tx) Item(id string) (Item, error) {
	return scanItem(t.tx.QueryRowContext(t.ctx, `SELECT `+itemCols+` FROM review_items WHERE id = ?`, id))
}

// Items lists items, newest first.
func (t *Tx) Items() ([]Item, error) {
	rows, err := t.tx.QueryContext(t.ctx, `SELECT `+itemCols+` FROM review_items ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// SetItemStatus changes an item's status.
func (t *Tx) SetItemStatus(id, status string) error {
	res, err := t.tx.ExecContext(t.ctx, `UPDATE review_items SET status = ?, updated_at = ? WHERE id = ?`, status, ts(t.now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}

// InsertDecision stores a decision.
func (t *Tx) InsertDecision(d Decision) error {
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO decisions (item_id, approval_id, actor, verdict, comment, key_id, signature, auth_time, acr, amr, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`, d.ItemID, d.ApprovalID, d.Actor, d.Verdict, d.Comment, d.KeyID, d.Signature, ts(d.AuthTime), d.ACR, d.AMR,
		ts(t.now))
	return err
}

// Decisions lists the decisions on an item in order.
func (t *Tx) Decisions(itemID string) ([]Decision, error) {
	rows, err := t.tx.QueryContext(t.ctx, `SELECT id, item_id, approval_id, actor, verdict, comment, key_id, signature, auth_time, acr, amr, created_at
		FROM decisions WHERE item_id = ? ORDER BY id`, itemID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Decision
	for rows.Next() {
		var d Decision
		var at, c string
		if err := rows.Scan(&d.ID, &d.ItemID, &d.ApprovalID, &d.Actor, &d.Verdict, &d.Comment, &d.KeyID, &d.Signature, &at, &d.ACR, &d.AMR, &c); err != nil {
			return nil, err
		}
		d.AuthTime, d.CreatedAt = parseTS(at), parseTS(c)
		out = append(out, d)
	}
	return out, rows.Err()
}

const approvalCols = `approval_id, item_id, payload, digest, envelope, status, approved_at, expires_at, revoked_by, revoke_note, created_at, updated_at`

func scanApproval(r scanner) (Approval, error) {
	var a Approval
	var env []byte
	var at, ex, c, u string
	err := r.Scan(&a.ApprovalID, &a.ItemID, &a.Payload, &a.Digest, &env, &a.Status, &at, &ex, &a.RevokedBy, &a.RevokeNote, &c, &u)
	if errors.Is(err, sql.ErrNoRows) {
		return Approval{}, ErrNotFound
	}
	a.Envelope = env
	a.ApprovedAt, a.ExpiresAt, a.CreatedAt, a.UpdatedAt = parseTS(at), parseTS(ex), parseTS(c), parseTS(u)
	return a, err
}

// InsertApproval stores a new approval round.
func (t *Tx) InsertApproval(a Approval) error {
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO approvals (`+approvalCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, a.ApprovalID, a.ItemID, a.Payload,
		a.Digest, a.Envelope, a.Status, ts(a.ApprovedAt), ts(a.ExpiresAt), a.RevokedBy, a.RevokeNote, ts(t.now), ts(t.now))
	return err
}

// UpdateApproval writes status, envelope and revocation fields.
func (t *Tx) UpdateApproval(a Approval) error {
	res, err := t.tx.ExecContext(t.ctx, `UPDATE approvals SET envelope = ?, status = ?, revoked_by = ?, revoke_note = ?, updated_at = ? WHERE approval_id = ?`,
		a.Envelope, a.Status, a.RevokedBy, a.RevokeNote, ts(t.now), a.ApprovalID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}

// Approval reads one approval.
func (t *Tx) Approval(id string) (Approval, error) {
	return scanApproval(t.tx.QueryRowContext(t.ctx, `SELECT `+approvalCols+` FROM approvals WHERE approval_id = ?`, id))
}

// Approvals lists an item's approvals, oldest first.
func (t *Tx) Approvals(itemID string) ([]Approval, error) {
	rows, err := t.tx.QueryContext(t.ctx, `SELECT `+approvalCols+` FROM approvals WHERE item_id = ? ORDER BY created_at, approval_id`, itemID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Approval
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ---- audit ----

// AuditEntry is one record of the hash-chained audit log.
type AuditEntry struct {
	Seq      int64           `json:"seq"`
	TS       string          `json:"ts"`
	Actor    string          `json:"actor"`
	Action   string          `json:"action"`
	ItemID   string          `json:"item_id,omitempty"`
	Details  json.RawMessage `json:"details"`
	PrevHash string          `json:"prev_hash"`
	Hash     string          `json:"hash"`
}

// GenesisHash is the prev_hash of the first entry.
var GenesisHash = strings.Repeat("0", 64)

func entryHash(prev string, seq int64, tsv, actor, action, item, details string) string {
	b, _ := json.Marshal(struct {
		Prev    string `json:"prev_hash"`
		Seq     int64  `json:"seq"`
		TS      string `json:"ts"`
		Actor   string `json:"actor"`
		Action  string `json:"action"`
		ItemID  string `json:"item_id"`
		Details string `json:"details"`
	}{prev, seq, tsv, actor, action, item, details})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Audit appends one entry to the chain (inside the transaction of the change it records).
func (t *Tx) Audit(actor, action, itemID string, details any) error {
	d, err := json.Marshal(details)
	if err != nil {
		return err
	}
	if details == nil {
		d = []byte("{}")
	}
	var seq int64
	prev := GenesisHash
	err = t.tx.QueryRowContext(t.ctx, `SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if errors.Is(err, sql.ErrNoRows) {
		seq, prev = 0, GenesisHash
	}
	seq++
	tsv := ts(t.now)
	h := entryHash(prev, seq, tsv, actor, action, itemID, string(d))
	_, err = t.tx.ExecContext(t.ctx, `INSERT INTO audit (seq, ts, actor, action, item_id, details, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)`,
		seq, tsv, actor, action, itemID, string(d), prev, h)
	return err
}

// AuditLog returns the entries (all when itemID is empty).
func (s *Store) AuditLog(ctx context.Context, itemID string) ([]AuditEntry, error) {
	q := `SELECT seq, ts, actor, action, item_id, details, prev_hash, hash FROM audit`
	var args []any
	if itemID != "" {
		q += ` WHERE item_id = ?`
		args = append(args, itemID)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY seq`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var d string
		if err := rows.Scan(&e.Seq, &e.TS, &e.Actor, &e.Action, &e.ItemID, &d, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		e.Details = json.RawMessage(d)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ErrAuditTampered is returned by VerifyAudit for a broken chain.
var ErrAuditTampered = errors.New("store: the audit chain does not verify")

// VerifyAudit recomputes the whole chain: contiguous sequence numbers from 1, each prev_hash equal to the previous hash, each hash recomputed
// from the entry. It returns the number of entries and the head hash (to be anchored outside the database: a truncation of the tail is only
// detectable against an earlier anchored head).
func (s *Store) VerifyAudit(ctx context.Context) (int64, string, error) {
	entries, err := s.AuditLog(ctx, "")
	if err != nil {
		return 0, "", err
	}
	prev := GenesisHash
	for i, e := range entries {
		if e.Seq != int64(i+1) {
			return 0, "", fmt.Errorf("%w: sequence gap at %d", ErrAuditTampered, e.Seq)
		}
		if e.PrevHash != prev {
			return 0, "", fmt.Errorf("%w: entry %d does not link to its predecessor", ErrAuditTampered, e.Seq)
		}
		if h := entryHash(e.PrevHash, e.Seq, e.TS, e.Actor, e.Action, e.ItemID, string(e.Details)); h != e.Hash {
			return 0, "", fmt.Errorf("%w: entry %d was modified", ErrAuditTampered, e.Seq)
		}
		prev = e.Hash
	}
	return int64(len(entries)), prev, nil
}

// ---- sessions ----

// HashToken is the stored form of a session id or login state.
func HashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// InsertSession stores a session.
func (s *Store) InsertSession(ctx context.Context, se Session) error {
	g, _ := json.Marshal(se.Groups)
	r, _ := json.Marshal(se.Roles)
	a, _ := json.Marshal(se.AMR)
	mfa := 0
	if se.MFA {
		mfa = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (id_hash, subject, email, name, username, groups_json, roles_json, auth_time, acr, amr_json, mfa, csrf, created_at, expires_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, se.IDHash, se.Subject, se.Email, se.Name, se.Username, string(g), string(r), ts(se.AuthTime), se.ACR, string(a), mfa,
		se.CSRF, ts(se.CreatedAt), ts(se.ExpiresAt))
	return err
}

// SessionByHash reads an unexpired session.
func (s *Store) SessionByHash(ctx context.Context, idHash string) (Session, error) {
	var se Session
	var g, r, a, at, c, e string
	var mfa int
	err := s.db.QueryRowContext(ctx, `SELECT id_hash, subject, email, name, username, groups_json, roles_json, auth_time, acr, amr_json, mfa, csrf, created_at, expires_at
		FROM sessions WHERE id_hash = ?`, idHash).Scan(&se.IDHash, &se.Subject, &se.Email, &se.Name, &se.Username, &g, &r, &at, &se.ACR, &a, &mfa, &se.CSRF, &c, &e)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, err
	}
	_ = json.Unmarshal([]byte(g), &se.Groups)
	_ = json.Unmarshal([]byte(r), &se.Roles)
	_ = json.Unmarshal([]byte(a), &se.AMR)
	se.MFA = mfa == 1
	se.AuthTime, se.CreatedAt, se.ExpiresAt = parseTS(at), parseTS(c), parseTS(e)
	if !s.Now().Before(se.ExpiresAt) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, idHash)
		return Session{}, ErrNotFound
	}
	return se, nil
}

// DeleteSession removes a session (logout).
func (s *Store) DeleteSession(ctx context.Context, idHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, idHash)
	return err
}

// InsertLoginState stores a pending authorization request (and purges requests older than an hour, so unauthenticated /login calls cannot
// grow the table without bound).
func (s *Store) InsertLoginState(ctx context.Context, ls LoginState) error {
	_, _ = s.db.ExecContext(ctx, `DELETE FROM login_states WHERE created_at < ?`, ts(s.Now().Add(-time.Hour)))
	_, err := s.db.ExecContext(ctx, `INSERT INTO login_states (state_hash, code_verifier, nonce, return_to, created_at) VALUES (?,?,?,?,?)`,
		ls.StateHash, ls.CodeVerifier, ls.Nonce, ls.ReturnTo, ts(ls.CreatedAt))
	return err
}

// TakeLoginState reads and deletes a pending authorization request (single use) that is younger than maxAge.
func (s *Store) TakeLoginState(ctx context.Context, stateHash string, maxAge time.Duration) (LoginState, error) {
	var ls LoginState
	var c string
	err := s.db.QueryRowContext(ctx, `SELECT state_hash, code_verifier, nonce, return_to, created_at FROM login_states WHERE state_hash = ?`, stateHash).
		Scan(&ls.StateHash, &ls.CodeVerifier, &ls.Nonce, &ls.ReturnTo, &c)
	if errors.Is(err, sql.ErrNoRows) {
		return LoginState{}, ErrNotFound
	}
	if err != nil {
		return LoginState{}, err
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM login_states WHERE state_hash = ?`, stateHash)
	if err != nil {
		return LoginState{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return LoginState{}, ErrNotFound
	}
	ls.CreatedAt = parseTS(c)
	if s.Now().Sub(ls.CreatedAt) > maxAge {
		return LoginState{}, ErrNotFound
	}
	// purge stale states opportunistically
	_, _ = s.db.ExecContext(ctx, `DELETE FROM login_states WHERE created_at < ?`, ts(s.Now().Add(-maxAge)))
	return ls, nil
}
