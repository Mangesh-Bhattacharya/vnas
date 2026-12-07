package db

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOpenCreatesPrivateFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	p := filepath.Join(t.TempDir(), "vnas.db")
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec(`CREATE TABLE t(x)`); err != nil { // force WAL/SHM creation
		t.Fatal(err)
	}
	for _, f := range []string{p, p + "-wal", p + "-shm"} {
		st, err := os.Stat(f)
		if err != nil {
			continue
		}
		if m := st.Mode().Perm(); m&0o077 != 0 {
			t.Errorf("%s mode %v, want no group/world access", filepath.Base(f), m)
		}
	}
}

func TestOpenTightensExistingFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	p := filepath.Join(t.TempDir(), "vnas.db")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	st, _ := os.Stat(p)
	if st.Mode().Perm() != FileMode {
		t.Fatalf("mode %v, want %v", st.Mode().Perm(), FileMode)
	}
}

func TestOpenRejectsURIMetacharacters(t *testing.T) {
	for _, p := range []string{"", "x.db?_pragma=foreign_keys(0)", "x.db#frag"} {
		if d, err := Open(p); err == nil {
			d.Close()
			t.Errorf("Open(%q) succeeded", p)
		}
	}
}

func TestHardeningPragmas(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "vnas.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for pragma, want := range map[string]int{"foreign_keys": 1, "trusted_schema": 0, "secure_delete": 1, "cell_size_check": 1} {
		var got int
		if err := d.QueryRow("PRAGMA " + pragma).Scan(&got); err != nil {
			t.Fatal(pragma, err)
		}
		if got != want {
			t.Errorf("PRAGMA %s = %d, want %d", pragma, got, want)
		}
	}
}

func TestDroppedAuditTriggersAreRestored(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vnas.db")
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	for name := range auditTriggers {
		if _, err := d.Exec(`DROP TRIGGER ` + name); err != nil {
			t.Fatal(err)
		}
	}
	d.Close()

	d, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec(`INSERT INTO audit_log(at, action, prev_hash, hash, sig) VALUES (1,'x',x'',x'',x'')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM audit_log`); err == nil {
		t.Fatal("DELETE on audit_log succeeded; trigger not restored")
	}
	if _, err := d.Exec(`UPDATE audit_log SET action = 'y'`); err == nil {
		t.Fatal("UPDATE on audit_log succeeded; trigger not restored")
	}
}

func TestCorruptDatabaseRefusesToOpen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vnas.db")
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	d.Close()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	// Scribble over everything after the header page.
	for i := 4096; i < len(b); i++ {
		b[i] ^= 0x5a
	}
	if err := os.WriteFile(p, b, FileMode); err != nil {
		t.Fatal(err)
	}
	if d, err := Open(p); err == nil {
		d.Close()
		t.Fatal("corrupt database opened without error")
	}
}
