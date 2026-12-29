package pki

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Several processes starting on one empty directory must end up with the same key.
func TestKeyFilesCreatedOnce(t *testing.T) {
	for name, load := range map[string]func(string) (string, error){
		"signing key": func(p string) (string, error) { _, id, err := LoadOrCreateSigningKey(p); return id, err },
		"key encryption key": func(p string) (string, error) {
			k, err := LoadOrCreateKEK(p)
			return string(k), err
		},
	} {
		t.Run(name, func(t *testing.T) {
			for range 10 {
				dir := t.TempDir()
				path := filepath.Join(dir, "k")
				var got [4]string
				var errs [4]error
				var wg sync.WaitGroup
				for i := range got {
					wg.Go(func() { got[i], errs[i] = load(path) })
				}
				wg.Wait()
				if err := errors.Join(errs[:]...); err != nil {
					t.Fatal(err)
				}
				for _, g := range got[1:] {
					if g != got[0] {
						t.Fatal("two callers got different keys")
					}
				}
				st, err := os.Stat(path)
				if err != nil || st.Mode().Perm() != 0o600 {
					t.Fatalf("mode %v, %v", st, err)
				}
				if ents, _ := os.ReadDir(dir); len(ents) != 1 {
					t.Fatalf("temporary files left: %v", ents)
				}
			}
		})
	}
}

func TestCreateFileNeverReplaces(t *testing.T) {
	for name, create := range map[string]func(string, []byte, os.FileMode) error{"link": createFile, "exclusive": writeExclusive} {
		p := filepath.Join(t.TempDir(), "k")
		if err := create(p, []byte("one"), 0o600); err != nil {
			t.Fatal(name, err)
		}
		if err := create(p, []byte("two"), 0o600); !errors.Is(err, fs.ErrExist) {
			t.Fatalf("%s: second create: %v", name, err)
		}
		if b, _ := os.ReadFile(p); string(b) != "one" {
			t.Fatalf("%s: content %q", name, b)
		}
	}
}
