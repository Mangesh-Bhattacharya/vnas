// Package db opens the SQLite database and applies embedded migrations.
//
// SQLite is the default because a vNAS is usually one household or small team
// on one box: zero extra processes, a single file to back up, and WAL mode
// handles the concurrency. The SQL is kept portable so a PostgreSQL store can
// be added for multi-node deployments (see docs/ARCHITECTURE.md).
package db

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"sort"
	"strings"

	_ "modernc.org/sqlite" // pure Go: no cgo, so the server cross-compiles to a single static binary
)

//go:embed migrations/*.sql
var migrations embed.FS

// FileMode is the permission for the database and every file SQLite derives
// from it (-wal, -shm, journals inherit the main file's mode). The database
// holds password-equivalent auth hashes, wrapped keys and session hashes.
const FileMode fs.FileMode = 0o600

// pragmas applied to every connection.
//   - trusted_schema(0): schema-defined triggers/views may not call functions
//     with side effects. Protects against a tampered or restored-from-elsewhere
//     database file smuggling behaviour in through its own schema.
//   - cell_size_check(1): extra b-tree sanity checks, so corruption surfaces as
//     an error instead of undefined reads.
const pragmas = "_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)" +
	"&_pragma=synchronous(NORMAL)&_pragma=secure_delete(ON)&_pragma=trusted_schema(0)&_pragma=cell_size_check(1)"

// auditTriggers must exist for the audit log to be append-only inside SQLite.
var auditTriggers = map[string]string{
	"audit_no_update": `CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END`,
	"audit_no_delete": `CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END`,
}

func Open(path string) (*sql.DB, error) {
	// The path is spliced into a file: URI; '?' or '#' would be parsed as URI
	// syntax and could silently override the pragmas above.
	if path == "" || strings.ContainsAny(path, "?#") {
		return nil, fmt.Errorf("invalid database path %q", path)
	}
	if err := ensurePrivateFile(path); err != nil {
		return nil, err
	}
	d, err := sql.Open("sqlite", "file:"+path+"?"+pragmas)
	if err != nil {
		return nil, err
	}
	// One connection serializes writers and sidesteps SQLITE_BUSY; ample for a NAS.
	d.SetMaxOpenConns(1)
	if err := d.Ping(); err != nil {
		d.Close()
		return nil, err
	}
	if err := integrityCheck(d); err != nil {
		d.Close()
		return nil, err
	}
	if err := migrate(d); err != nil {
		d.Close()
		return nil, err
	}
	if err := ensureAuditTriggers(d); err != nil {
		d.Close()
		return nil, err
	}
	// WAL/SHM are created on first use with the main file's mode; tighten any
	// left behind by an older build that created the database 0644.
	for _, suffix := range []string{"-wal", "-shm"} {
		tighten(path + suffix)
	}
	return d, nil
}

// ensurePrivateFile creates the database file 0600 before SQLite touches it
// (SQLite would otherwise create it with the process umask, typically 0644),
// and tightens an existing file that is group/world accessible.
func ensurePrivateFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, FileMode) // #nosec G304 -- operator-configured path
	if err == nil {
		return f.Close()
	}
	if !errors.Is(err, fs.ErrExist) {
		return err
	}
	tighten(path)
	return nil
}

func tighten(path string) {
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm()&0o077 == 0 {
		return
	}
	if err := os.Chmod(path, FileMode); err != nil {
		slog.Warn("database file is group/world accessible and could not be fixed", "path", path, "mode", st.Mode().Perm().String(), "err", err)
		return
	}
	slog.Warn("tightened database file permissions", "path", path, "was", st.Mode().Perm().String(), "now", FileMode.String())
}

// integrityCheck refuses to start on a corrupt database rather than serving
// (and syncing to clients) wrong metadata. quick_check is O(N) but skips the
// index-vs-table cross-check, so it stays fast at NAS scale.
func integrityCheck(d *sql.DB) error {
	rows, err := d.Query(`PRAGMA quick_check`)
	if err != nil {
		return fmt.Errorf("integrity check: %w", err)
	}
	defer rows.Close()
	var problems []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return fmt.Errorf("integrity check: %w", err)
		}
		if s != "ok" {
			problems = append(problems, s)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("integrity check: %w", err)
	}
	if len(problems) > 0 {
		if len(problems) > 5 {
			problems = append(problems[:5], "...")
		}
		return fmt.Errorf("database failed integrity check (restore from backup): %s", strings.Join(problems, "; "))
	}
	return nil
}

// ensureAuditTriggers detects the append-only triggers having been dropped
// (only possible with direct write access to the file) and restores them.
// The hash chain still exposes any rows changed while they were missing.
func ensureAuditTriggers(d *sql.DB) error {
	for name, ddl := range auditTriggers {
		var n int
		if err := d.QueryRow(`SELECT COUNT(*) FROM sqlite_schema WHERE type = 'trigger' AND name = ?`, name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		slog.Error("SECURITY: audit_log trigger was missing; database was modified outside vnasd. Restoring it - run `vnasd audit-verify`.", "trigger", name)
		if _, err := d.Exec(ddl); err != nil {
			return fmt.Errorf("restore %s: %w", name, err)
		}
	}
	return nil
}

func migrate(d *sql.DB) error {
	if _, err := d.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		return err
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, n := range names {
		var exists int
		if err := d.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE name = ?`, n).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		body, err := migrations.ReadFile(n)
		if err != nil {
			return err
		}
		tx, err := d.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", n, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(name, applied_at) VALUES (?, strftime('%s','now'))`, n); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Tx runs fn in a transaction, committing on nil error.
func Tx(ctx context.Context, d *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// IsUniqueViolation reports whether err is a UNIQUE/PRIMARY KEY constraint failure.
func IsUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}
