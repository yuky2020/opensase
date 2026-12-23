package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// TestWriteFileAtomic checks that a failed export neither replaces an earlier file nor leaves
// a partial one, and that the result is private even over a file that was not.
func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "export.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil { //nolint:gosec // G306: a readable file is the case under test
		t.Fatal(err)
	}
	cut := errors.New("cut")
	if err := writeFileAtomic(path, func(w io.Writer) error { _, _ = io.WriteString(w, "half"); return cut }); !errors.Is(err, cut) {
		t.Fatalf("error %v", err)
	}
	check := func(want string) {
		t.Helper()
		b, err := os.ReadFile(path) //nolint:gosec // G304: a file of this test
		if err != nil || string(b) != want {
			t.Fatalf("content %q, %v; want %q", b, err, want)
		}
		if l, _ := os.ReadDir(dir); len(l) != 1 {
			t.Fatalf("files left: %v", l)
		}
	}
	check("old")
	if err := writeFileAtomic(path, func(w io.Writer) error { _, err := io.WriteString(w, "new"); return err }); err != nil {
		t.Fatal(err)
	}
	check("new")
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", st.Mode(), err)
	}
}
