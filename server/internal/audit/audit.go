// Package audit writes a tamper-evident, append-only audit log.
//
// Each row stores hash = SHA-256(prev_hash || canonical row) and an Ed25519
// signature over that hash. Editing, deleting, or reordering any row breaks
// the chain, which `vnasd audit-verify` detects. SQLite triggers additionally
// reject UPDATE/DELETE. For protection against a fully compromised host, ship
// rows to an external append-only sink as well (docs/SECURITY.md §6).
package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/vnas/vnas/server/internal/httpx"
)

type Log struct {
	db  *sql.DB
	key ed25519.PrivateKey
	mu  sync.Mutex
	// OnRecord, if set, observes every action (metrics and alerting hook).
	OnRecord func(action, actorUser string, writeErr error)
}

type Entry struct {
	Seq       int64          `json:"seq"`
	At        int64          `json:"at"`
	ActorUser string         `json:"actorUser,omitempty"`
	ActorDev  string         `json:"actorDevice,omitempty"`
	Action    string         `json:"action"`
	Target    string         `json:"target,omitempty"`
	IP        string         `json:"ip,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

func New(db *sql.DB, key ed25519.PrivateKey) *Log { return &Log{db: db, key: key} }

// Record appends an entry. Audit failures are logged loudly but do not fail the request.
func (l *Log) Record(ctx context.Context, actorUser, actorDev, action, target string, details map[string]any) {
	err := l.record(ctx, actorUser, actorDev, action, target, details)
	if err != nil {
		slog.Error("AUDIT WRITE FAILED", "action", action, "err", err)
	}
	if l.OnRecord != nil {
		l.OnRecord(action, actorUser, err)
	}
}

func (l *Log) record(ctx context.Context, actorUser, actorDev, action, target string, details map[string]any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if details == nil {
		details = map[string]any{}
	}
	dj, err := json.Marshal(details)
	if err != nil {
		return err
	}
	at := time.Now().Unix()
	ip := httpx.IP(ctx)

	prev := make([]byte, 32)
	err = l.db.QueryRowContext(ctx, `SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&prev)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	h := rowHash(prev, at, actorUser, actorDev, action, target, ip, dj)
	sig := ed25519.Sign(l.key, h)
	_, err = l.db.ExecContext(ctx, `INSERT INTO audit_log(at, actor_user, actor_dev, action, target, ip, details, prev_hash, hash, sig)
		VALUES (?,?,?,?,?,?,?,?,?,?)`, at, actorUser, actorDev, action, target, ip, string(dj), prev, h, sig)
	return err
}

func rowHash(prev []byte, at int64, user, dev, action, target, ip string, details []byte) []byte {
	h := sha256.New()
	h.Write(prev)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(at))
	h.Write(ts[:])
	for _, f := range [][]byte{[]byte(user), []byte(dev), []byte(action), []byte(target), []byte(ip), details} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(f)))
		h.Write(n[:]) // length-prefix every field so boundaries cannot be shifted
		h.Write(f)
	}
	return h.Sum(nil)
}

// Verify walks the whole chain. It returns the number of rows checked.
func Verify(ctx context.Context, db *sql.DB, pub ed25519.PublicKey) (int, error) {
	rows, err := db.QueryContext(ctx, `SELECT seq, at, COALESCE(actor_user,''), COALESCE(actor_dev,''), action, COALESCE(target,''), COALESCE(ip,''), details, prev_hash, hash, sig FROM audit_log ORDER BY seq`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	prev := make([]byte, 32)
	n := 0
	for rows.Next() {
		var seq, at int64
		var user, dev, action, target, ip, details string
		var p, h, sig []byte
		if err := rows.Scan(&seq, &at, &user, &dev, &action, &target, &ip, &details, &p, &h, &sig); err != nil {
			return n, err
		}
		if !bytes.Equal(p, prev) {
			return n, fmt.Errorf("row %d: chain broken (prev_hash mismatch)", seq)
		}
		if want := rowHash(p, at, user, dev, action, target, ip, []byte(details)); !bytes.Equal(want, h) {
			return n, fmt.Errorf("row %d: content does not match hash", seq)
		}
		if !ed25519.Verify(pub, h, sig) {
			return n, fmt.Errorf("row %d: bad signature", seq)
		}
		// AUTOINCREMENT never reuses or skips a seq on a committed insert, so a gap means rows were removed.
		if seq != int64(n)+1 {
			return n, fmt.Errorf("row %d: expected seq %d (rows deleted)", seq, n+1)
		}
		prev = h
		n++
	}
	if err := rows.Err(); err != nil {
		return n, err
	}
	// A truncated tail is still a valid chain. sqlite_sequence keeps the highest
	// seq ever issued, so rows deleted from the end show up as a shortfall.
	var issued int64
	err = db.QueryRowContext(ctx, `SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'`).Scan(&issued)
	if err != nil && err != sql.ErrNoRows {
		return n, err
	}
	if issued != int64(n) {
		return n, fmt.Errorf("log ends at seq %d but %d entries were written (tail truncated)", n, issued)
	}
	return n, nil
}

// Head returns the newest seq and hash. Recording it off-box (ticket, chat,
// paper) lets a later audit-verify prove nothing was rolled back, which a
// local check cannot do against an attacker who also holds the audit key.
func Head(ctx context.Context, db *sql.DB) (int64, []byte, error) {
	var seq int64
	var h []byte
	err := db.QueryRowContext(ctx, `SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&seq, &h)
	if err == sql.ErrNoRows {
		return 0, nil, nil
	}
	return seq, h, err
}

// Query returns recent entries for the admin UI.
func Query(ctx context.Context, db *sql.DB, beforeSeq int64, limit int, user string) ([]Entry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if beforeSeq <= 0 {
		beforeSeq = 1 << 62
	}
	rows, err := db.QueryContext(ctx, `SELECT seq, at, COALESCE(actor_user,''), COALESCE(actor_dev,''), action, COALESCE(target,''), COALESCE(ip,''), details
		FROM audit_log WHERE seq < ? AND (? = '' OR actor_user = ?) ORDER BY seq DESC LIMIT ?`, beforeSeq, user, user, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var d string
		if err := rows.Scan(&e.Seq, &e.At, &e.ActorUser, &e.ActorDev, &e.Action, &e.Target, &e.IP, &d); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(d), &e.Details)
		out = append(out, e)
	}
	return out, rows.Err()
}
