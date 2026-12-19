package store_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/dertown/network-control-centre/internal/store"
)

// tableExists reports whether the migrations created the named table.
func tableExists(t *testing.T, db *sql.DB, name string) bool {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// TestOpenPathMigrates checks that an in-memory database gets the core tables.
func TestOpenPathMigrates(t *testing.T) {
	st, err := store.OpenPath(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, tbl := range []string{"users", "sessions", "audit_log", "targets", "snapshots", "local_secrets", "certificates"} {
		if !tableExists(t, st.DB, tbl) {
			t.Errorf("table %s missing after migration", tbl)
		}
	}
}

// TestOpenCreatesDirAndIsIdempotent opens the same on-disk database twice: the data
// directory is created and re-running the migrations keeps existing rows.
func TestOpenCreatesDirAndIsIdempotent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "data")
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.Exec(`INSERT INTO users (username, password_hash, role) VALUES ('a','h','admin')`); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	var n int
	if err := st2.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("users after reopen = %d, %v", n, err)
	}
}

// TestOpenFailsOnBadDir covers the error path when the data directory cannot be created.
func TestOpenFailsOnBadDir(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	st, err := store.OpenPath(file)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if _, err := store.Open(filepath.Join(file, "sub")); err == nil {
		t.Fatal("expected an error when the data dir is under a file")
	}
}

// TestTx checks that Tx commits on success and rolls back when fn fails.
func TestTx(t *testing.T) {
	st, _ := store.OpenPath(":memory:")
	defer st.Close()
	ctx := context.Background()
	ins := `INSERT INTO users (username, password_hash, role) VALUES (?, 'h', 'admin')`
	if err := st.Tx(ctx, func(tx *sql.Tx) error { _, err := tx.Exec(ins, "ok"); return err }); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err := st.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(ins, "rolled-back"); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want boom", err)
	}
	var n int
	st.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	if n != 1 {
		t.Fatalf("users = %d, want 1 (second insert must roll back)", n)
	}
}
