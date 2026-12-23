package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// app set writes only on top of the policy it read.
func TestAppSetIfMatch(t *testing.T) {
	dir := t.TempDir()
	if err := pkiInit([]string{"-dir", dir, "-cp-san", "127.0.0.1,localhost"}); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "controlplane.crt"), filepath.Join(dir, "controlplane.key"))
	if err != nil {
		t.Fatal(err)
	}
	current, sent := `"v1"`, ""
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("ETag", `"v1"`)
			_, _ = w.Write([]byte("{}"))
			return
		}
		if sent = r.Header.Get("If-Match"); sent != current {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		_, _ = w.Write([]byte("{}"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	apps := filepath.Join(dir, "apps.json")
	if err := os.WriteFile(apps, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := &globals{url: srv.URL, ca: filepath.Join(dir, "root.crt"), token: "test", timeout: 5 * time.Second}
	if err := appSet(context.Background(), g, []string{"-tenant", "acme", "-file", apps}); err != nil {
		t.Fatal(err)
	}
	if sent != `"v1"` {
		t.Fatalf("If-Match = %q", sent)
	}
	current = `"v2"` // another admin saved
	err = appSet(context.Background(), g, []string{"-tenant", "acme", "-file", apps})
	if err == nil || !strings.Contains(err.Error(), "run the command again") {
		t.Fatalf("changed policy: %v", err)
	}
}
