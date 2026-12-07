package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vnas/vnas/server/internal/db"
)

func setup(t *testing.T, rows int) (*sql.DB, ed25519.PublicKey) {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "vnas.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	l := New(d, priv)
	for i := 0; i < rows; i++ {
		l.Record(context.Background(), "u1", "", "test.action", "", map[string]any{"i": i})
	}
	return d, pub
}

// tamper drops the append-only triggers, as someone with write access to the file could.
func tamper(t *testing.T, d *sql.DB, stmt string) {
	t.Helper()
	for _, s := range []string{`DROP TRIGGER audit_no_delete`, `DROP TRIGGER audit_no_update`, stmt} {
		if _, err := d.Exec(s); err != nil {
			t.Fatal(s, err)
		}
	}
}

func TestVerifyIntact(t *testing.T) {
	d, pub := setup(t, 5)
	n, err := Verify(context.Background(), d, pub)
	if err != nil || n != 5 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	seq, h, err := Head(context.Background(), d)
	if err != nil || seq != 5 || len(h) != 32 {
		t.Fatalf("head seq=%d len=%d err=%v", seq, len(h), err)
	}
}

func TestVerifyEmpty(t *testing.T) {
	d, pub := setup(t, 0)
	if n, err := Verify(context.Background(), d, pub); err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestVerifyDetectsTailTruncation(t *testing.T) {
	d, pub := setup(t, 5)
	tamper(t, d, `DELETE FROM audit_log WHERE seq > 3`)
	_, err := Verify(context.Background(), d, pub)
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("tail truncation not detected: %v", err)
	}
}

func TestVerifyDetectsMiddleDeletion(t *testing.T) {
	d, pub := setup(t, 5)
	tamper(t, d, `DELETE FROM audit_log WHERE seq = 3`)
	if _, err := Verify(context.Background(), d, pub); err == nil {
		t.Fatal("middle deletion not detected")
	}
}

func TestVerifyDetectsEdit(t *testing.T) {
	d, pub := setup(t, 5)
	tamper(t, d, `UPDATE audit_log SET actor_user = 'someone-else' WHERE seq = 2`)
	if _, err := Verify(context.Background(), d, pub); err == nil {
		t.Fatal("edit not detected")
	}
}

func TestVerifyDetectsWrongKey(t *testing.T) {
	d, _ := setup(t, 2)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(context.Background(), d, other); err == nil {
		t.Fatal("signature under a different key accepted")
	}
}
