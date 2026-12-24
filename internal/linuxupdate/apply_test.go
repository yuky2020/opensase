//go:build linux

package linuxupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/yuky2020/opensase/internal/selfupdate"
)

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type applyFixture struct {
	dir         string
	requestPath string
	statePath   string
	packagesDir string
	lockPath    string
	markerPath  string
	now         time.Time
}

func newApplyFixture(t *testing.T, format Format) *applyFixture {
	t.Helper()
	dir := t.TempDir()
	f := &applyFixture{
		dir:         dir,
		requestPath: filepath.Join(dir, "opensase", "install-request.json"),
		statePath:   filepath.Join(dir, "opensase-update", "state.json"),
		packagesDir: filepath.Join(dir, "opensase-update", "packages"),
		lockPath:    filepath.Join(dir, "opensase-update", "lock"),
		markerPath:  filepath.Join(dir, "package-format"),
		now:         time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
	}
	if format != "" {
		if err := os.WriteFile(f.markerPath, []byte(string(format)+"\n"), 0o644); err != nil {
			t.Fatalf("write marker: %v", err)
		}
	}
	return f
}

func (f *applyFixture) writeReq(t *testing.T, id, ver, releaseURL string) {
	t.Helper()
	if err := writeRequest(f.requestPath, installRequest{
		ID:         id,
		Version:    ver,
		ReleaseURL: releaseURL,
		CreatedAt:  f.now,
	}); err != nil {
		t.Fatalf("writeRequest: %v", err)
	}
}

func (f *applyFixture) baseConfig(httpClient *http.Client, runner CommandRunner) Config {
	return Config{
		RequestPath:    f.requestPath,
		StatePath:      f.statePath,
		PackagesDir:    f.packagesDir,
		LockPath:       f.lockPath,
		MarkerPath:     f.markerPath,
		BinaryPath:     DefaultBinaryPath,
		PacmanLockPath: filepath.Join(f.dir, "db.lck"),
		PacmanLockPoll: 5 * time.Millisecond,
		PacmanLockWait: 50 * time.Millisecond,
		Current:        "1.3.0",
		HTTP:           httpClient,
		Verifier:       func(_, _ []byte, _ string) error { return nil },
		Run:            runner,
		LookPath:       func(name string) (string, error) { return "/usr/bin/" + name, nil },
		Now:            func() time.Time { return f.now },
		Logger:         slog.New(slog.DiscardHandler),
	}
}

func TestApplyLockBusyLeavesRequestUntouched(t *testing.T) {
	f := newApplyFixture(t, FormatDeb)
	f.writeReq(t, testReqID, "1.4.0", "https://example.com/v1.4.0/")

	if err := os.MkdirAll(filepath.Dir(f.lockPath), 0o755); err != nil {
		t.Fatalf("mkdir lock dir: %v", err)
	}
	held, err := os.OpenFile(f.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("open lock: %v", err)
	}
	defer held.Close()
	if err := unix.Flock(int(held.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("flock: %v", err)
	}
	defer func() {
		_ = unix.Flock(int(held.Fd()), unix.LOCK_UN)
	}()

	var runCalls atomic.Int32
	cfg := f.baseConfig(nil, func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
		runCalls.Add(1)
		return nil, nil
	})
	if err := Apply(context.Background(), cfg); err != nil {
		t.Fatalf("Apply when lock busy returned error: %v", err)
	}
	if runCalls.Load() != 0 {
		t.Errorf("command runner called %d times when lock busy, want 0", runCalls.Load())
	}
	if _, err := os.Stat(f.requestPath); err != nil {
		t.Errorf("request file was removed while lock busy: %v", err)
	}
	if _, found, err := readState(f.statePath); err != nil || found {
		t.Errorf("state file should not be written while lock busy (found=%v err=%v)", found, err)
	}
}

func TestApplySuccessPhasesAndCleanup(t *testing.T) {
	f := newApplyFixture(t, FormatDeb)

	// Pre-populate an old version directory and the TUF cache directory.
	oldDir := filepath.Join(f.packagesDir, "1.2.0")
	tufDir := filepath.Join(f.packagesDir, "tuf")
	if err := os.MkdirAll(oldDir, 0o700); err != nil {
		t.Fatalf("mkdir oldDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(oldDir, "old.deb"), []byte("old"), 0o600); err != nil {
		t.Fatalf("write old.deb: %v", err)
	}
	if err := os.MkdirAll(tufDir, 0o700); err != nil {
		t.Fatalf("mkdir tufDir: %v", err)
	}
	tufFile := filepath.Join(tufDir, "root.json")
	if err := os.WriteFile(tufFile, []byte(`{"tuf":true}`), 0o600); err != nil {
		t.Fatalf("write tuf file: %v", err)
	}

	pkgName := AssetName(FormatDeb, "1.4.0")
	pkgBytes := []byte("fake-deb-package-1.4.0")
	sumsBytes := fmt.Appendf(nil, "%s  %s\n", sha256HexBytes(pkgBytes), pkgName)
	bundleBytes := []byte(`{"stub":"bundle"}`)

	var (
		mu             sync.Mutex
		observedPhases []string
		recordedDL     bool
	)
	recordDiskPhase := func(t *testing.T) {
		t.Helper()
		st, found, err := readState(f.statePath)
		if err != nil || !found {
			t.Errorf("readState failed: found=%v err=%v", found, err)
			return
		}
		if st.ID != testReqID {
			t.Errorf("state ID = %q, want %q", st.ID, testReqID)
		}
		mu.Lock()
		observedPhases = append(observedPhases, st.Phase)
		mu.Unlock()
	}

	files := map[string][]byte{
		"SHA256SUMS":               sumsBytes,
		"SHA256SUMS.sigstore.json": bundleBytes,
		pkgName:                    pkgBytes,
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		data, ok := files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		first := !recordedDL
		recordedDL = true
		mu.Unlock()
		if first {
			recordDiskPhase(t)
		}
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	f.writeReq(t, testReqID, "1.4.0", srv.URL+"/")

	var installedPath string
	cfg := f.baseConfig(srv.Client(), func(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
		if !slices.Equal(env, fixedEnv()) {
			t.Errorf("command %s got env %v, want fixed env", name, env)
		}
		switch name {
		case "dpkg-query":
			return []byte("opensase: /usr/bin/opensased\n"), nil
		case "apt-get":
			recordDiskPhase(t)
			installedPath = args[len(args)-1]
			if _, err := os.Stat(installedPath); err != nil {
				t.Errorf("package file missing at install time: %v", err)
			}
			return []byte("Setting up opensase (1.4.0)...\n"), nil
		default:
			t.Errorf("unexpected command %q", name)
			return nil, errors.New("unexpected command")
		}
	})
	cfg.Verifier = func(_, _ []byte, ver string) error {
		if ver != "1.4.0" {
			t.Errorf("verifier version = %q, want 1.4.0", ver)
		}
		recordDiskPhase(t)
		return nil
	}

	if err := Apply(context.Background(), cfg); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	recordDiskPhase(t)

	wantPhases := []string{
		selfupdate.PhaseDownloading,
		selfupdate.PhaseVerifying,
		selfupdate.PhaseInstalling,
		selfupdate.PhaseDone,
	}
	if !slices.Equal(observedPhases, wantPhases) {
		t.Errorf("disk phases = %v, want %v", observedPhases, wantPhases)
	}

	wantPkgPath := filepath.Join(f.packagesDir, "1.4.0", pkgName)
	if installedPath != wantPkgPath {
		t.Errorf("installed path = %q, want %q", installedPath, wantPkgPath)
	}

	// Request file was removed.
	if _, err := os.Stat(f.requestPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("request file still exists: %v", err)
	}
	// Old and current version dirs were removed, while tuf cache survived.
	if _, err := os.Stat(oldDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("old package dir still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.packagesDir, "1.4.0")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("current version dir still exists after install: %v", err)
	}
	if _, err := os.Stat(tufFile); err != nil {
		t.Errorf("TUF cache file was removed: %v", err)
	}
}

func TestApplyFailuresWriteFailedState(t *testing.T) {
	pkgName := AssetName(FormatDeb, "1.4.0")
	pkgBytes := []byte("fake-deb-package")
	sumsBytes := fmt.Appendf(nil, "%s  %s\n", sha256HexBytes(pkgBytes), pkgName)
	bundleBytes := []byte(`{"stub":"bundle"}`)

	tests := []struct {
		name           string
		reqVersion     string
		releaseURL     string
		ownerOut       string
		ownerErr       error
		installOut     string
		installErr     error
		wantErrPart    string
		wantNoDownload bool
		secret         string
	}{
		{
			name:           "owner not opensase",
			reqVersion:     "1.4.0",
			ownerOut:       "someone-else: /usr/bin/opensased\n",
			wantErrPart:    "not owned by the opensase package",
			wantNoDownload: true,
		},
		{
			name:           "owner command missing",
			reqVersion:     "1.4.0",
			ownerErr:       exec.ErrNotFound,
			wantErrPart:    "dpkg-query failed:",
			wantNoDownload: true,
		},
		{
			name:           "downgrade refused",
			reqVersion:     "1.2.0",
			ownerOut:       "opensase: /usr/bin/opensased\n",
			wantErrPart:    "not newer",
			wantNoDownload: true,
		},
		{
			name:           "same version refused",
			reqVersion:     "1.3.0",
			ownerOut:       "opensase: /usr/bin/opensased\n",
			wantErrPart:    "not newer",
			wantNoDownload: true,
		},
		{
			name:        "install fails with last output line",
			reqVersion:  "1.4.0",
			ownerOut:    "opensase: /usr/bin/opensased\n",
			installOut:  "Unpacking opensase...\nErrors were encountered\ndpkg: dependency problems prevent configuration\n\n",
			installErr:  errors.New("exit status 100"),
			wantErrPart: "apt-get failed: dpkg: dependency problems prevent configuration",
		},
		{
			name:        "credentials redacted from error",
			reqVersion:  "1.4.0",
			releaseURL:  "https://user:super-secret-pw@127.0.0.1:1/releases/",
			ownerOut:    "opensase: /usr/bin/opensased\n",
			wantErrPart: "download SHA256SUMS:",
			secret:      "super-secret-pw",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newApplyFixture(t, FormatDeb)

			// Seed TUF cache so we verify it is kept even on failure.
			tufFile := filepath.Join(f.packagesDir, "tuf", "root.json")
			if err := os.MkdirAll(filepath.Dir(tufFile), 0o700); err != nil {
				t.Fatalf("mkdir tuf: %v", err)
			}
			if err := os.WriteFile(tufFile, []byte("ok"), 0o600); err != nil {
				t.Fatalf("write tuf: %v", err)
			}

			var hits atomic.Int32
			files := map[string][]byte{
				"SHA256SUMS":               sumsBytes,
				"SHA256SUMS.sigstore.json": bundleBytes,
				pkgName:                    pkgBytes,
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				name := strings.TrimPrefix(r.URL.Path, "/")
				data, ok := files[name]
				if !ok {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write(data)
			}))
			defer srv.Close()

			relURL := tc.releaseURL
			client := srv.Client()
			if relURL == "" {
				relURL = srv.URL + "/"
			} else {
				client = &http.Client{Timeout: 500 * time.Millisecond}
			}
			f.writeReq(t, testReqID, tc.reqVersion, relURL)

			cfg := f.baseConfig(client, func(_ context.Context, _ []string, name string, _ ...string) ([]byte, error) {
				switch name {
				case "dpkg-query":
					return []byte(tc.ownerOut), tc.ownerErr
				case "apt-get":
					return []byte(tc.installOut), tc.installErr
				default:
					return nil, fmt.Errorf("unexpected tool %s", name)
				}
			})

			err := Apply(context.Background(), cfg)
			if err == nil {
				t.Fatalf("Apply succeeded, want error containing %q", tc.wantErrPart)
			}
			if !strings.Contains(err.Error(), tc.wantErrPart) {
				t.Errorf("Apply error = %q, want substring %q", err.Error(), tc.wantErrPart)
			}
			if tc.wantNoDownload && hits.Load() != 0 {
				t.Errorf("server received %d hits, want 0", hits.Load())
			}

			st, found, readErr := readState(f.statePath)
			if readErr != nil || !found {
				t.Fatalf("readState failed: found=%v err=%v", found, readErr)
			}
			if st.ID != testReqID {
				t.Errorf("state ID = %q, want %q", st.ID, testReqID)
			}
			if st.Phase != selfupdate.PhaseFailed {
				t.Errorf("state phase = %q, want %q", st.Phase, selfupdate.PhaseFailed)
			}
			if !strings.Contains(st.Error, tc.wantErrPart) {
				t.Errorf("state error = %q, want substring %q", st.Error, tc.wantErrPart)
			}
			if strings.ContainsAny(st.Error, "\n\r") {
				t.Errorf("state error is not single line: %q", st.Error)
			}
			if len(st.Error) > 200 {
				t.Errorf("state error length = %d, want <= 200", len(st.Error))
			}
			if tc.secret != "" {
				if strings.Contains(err.Error(), tc.secret) || strings.Contains(st.Error, tc.secret) {
					t.Errorf("secret leaked: err=%q state=%q", err.Error(), st.Error)
				}
			}

			// Current version dir must be removed after failed install, while TUF stays.
			if _, statErr := os.Stat(filepath.Join(f.packagesDir, tc.reqVersion)); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("version dir still exists after failure: %v", statErr)
			}
			if _, statErr := os.Stat(tufFile); statErr != nil {
				t.Errorf("TUF cache removed on failure: %v", statErr)
			}
		})
	}
}
