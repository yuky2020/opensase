package selfupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/yuky2020/opensase/pkg/api"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func newReleaseServer(t *testing.T, files map[string][]byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		data, ok := files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestVerifySumsOfflineFailures(t *testing.T) {
	malformed, err := os.ReadFile(filepath.Join("testdata", "malformed_bundle.json"))
	if err != nil {
		t.Fatalf("read malformed_bundle.json: %v", err)
	}
	incomplete, err := os.ReadFile(filepath.Join("testdata", "incomplete_bundle.json"))
	if err != nil {
		t.Fatalf("read incomplete_bundle.json: %v", err)
	}

	sampleSums := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  opensase-1.2.0-x64.msi\n")

	tests := []struct {
		name   string
		sums   []byte
		bundle []byte
		ver    string
	}{
		{name: "empty sums", sums: nil, bundle: incomplete, ver: "1.2.0"},
		{name: "empty bundle", sums: sampleSums, bundle: nil, ver: "1.2.0"},
		{name: "both empty", sums: nil, bundle: nil, ver: "1.2.0"},
		{name: "invalid version", sums: sampleSums, bundle: incomplete, ver: "dev"},
		{name: "malformed bundle json", sums: sampleSums, bundle: malformed, ver: "1.2.0"},
		{name: "incomplete bundle json", sums: sampleSums, bundle: incomplete, ver: "1.2.0"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifySums(tc.sums, tc.bundle, tc.ver); err == nil {
				t.Fatalf("VerifySums(%q) succeeded, want error", tc.name)
			}
		})
	}
}

func TestUpdaterRunSuccess(t *testing.T) {
	msiContent := []byte("fake-windows-msi-payload-for-1.2.0")
	msiName := "opensase-1.2.0-x64.msi"
	sumsContent := fmt.Appendf(nil,
		"%s  opensase-1.2.0-linux-amd64.tar.gz\n%s  %s\n",
		sha256Hex([]byte("other")),
		sha256Hex(msiContent),
		msiName,
	)
	bundleContent := []byte(`{"stub":"sigstore-bundle"}`)

	srv := newReleaseServer(t, map[string][]byte{
		sumsFileName:   sumsContent,
		bundleFileName: bundleContent,
		msiName:        msiContent,
	})

	var (
		verifiedSums   []byte
		verifiedBundle []byte
		verifiedVer    string
		installedMSI   string
		installedLog   string
	)

	fixedNow := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "updates")
	u := &Updater{
		Dir:     dir,
		Current: "1.1.0",
		HTTP:    srv.Client(),
		Now:     func() time.Time { return fixedNow },
		Logger:  slog.New(slog.DiscardHandler),
		Verifier: func(sums, bundle []byte, ver string) error {
			verifiedSums = append([]byte(nil), sums...)
			verifiedBundle = append([]byte(nil), bundle...)
			verifiedVer = ver
			return nil
		},
		Install: func(_ context.Context, msiPath, logPath string) error {
			installedMSI = msiPath
			installedLog = logPath
			return nil
		},
	}

	if got := u.State().Phase; got != PhaseIdle {
		t.Fatalf("initial phase = %q, want %q", got, PhaseIdle)
	}

	up := api.ClientUpdate{
		Version:    "1.2.0",
		ReleaseURL: srv.URL + "/",
	}
	if err := u.Run(context.Background(), up); err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	if !bytes.Equal(verifiedSums, sumsContent) {
		t.Errorf("verifier got wrong sums")
	}
	if !bytes.Equal(verifiedBundle, bundleContent) {
		t.Errorf("verifier got wrong bundle")
	}
	if verifiedVer != "1.2.0" {
		t.Errorf("verifier got version %q, want 1.2.0", verifiedVer)
	}

	wantMSI := filepath.Join(dir, "1.2.0", msiName)
	wantLog := filepath.Join(dir, "1.2.0", "install.log")
	if installedMSI != wantMSI {
		t.Errorf("Install msiPath = %q, want %q", installedMSI, wantMSI)
	}
	if installedLog != wantLog {
		t.Errorf("Install logPath = %q, want %q", installedLog, wantLog)
	}

	gotDiskMSI, err := os.ReadFile(wantMSI)
	if err != nil {
		t.Fatalf("read installed MSI: %v", err)
	}
	if !bytes.Equal(gotDiskMSI, msiContent) {
		t.Errorf("MSI content on disk mismatch")
	}

	st := u.State()
	if st.Phase != PhaseInstalling || st.Version != "1.2.0" || st.Error != "" || !st.At.Equal(fixedNow) {
		t.Errorf("unexpected final state: %+v", st)
	}
}

func TestUpdaterVerificationFailuresDeleteDownloads(t *testing.T) {
	msiContent := []byte("real-msi-bytes")
	msiName := "opensase-1.2.0-x64.msi"
	goodHash := sha256Hex(msiContent)
	badHash := sha256Hex([]byte("tampered-msi-bytes"))

	tests := []struct {
		name        string
		sums        string
		verifyErr   error
		wantErrPart string
	}{
		{
			name:        "hash mismatch",
			sums:        fmt.Sprintf("%s  %s\n", badHash, msiName),
			wantErrPart: "package checksum mismatch",
		},
		{
			name:        "missing MSI line",
			sums:        fmt.Sprintf("%s  other-file.msi\n%s  evil-%s\n%s  ./%s\n", goodHash, goodHash, msiName, goodHash, msiName),
			wantErrPart: "checksum not found",
		},
		{
			name:        "single space separator rejected",
			sums:        fmt.Sprintf("%s %s\n", goodHash, msiName),
			wantErrPart: "checksum not found",
		},
		{
			name:        "duplicate line",
			sums:        fmt.Sprintf("%s  %s\n%s  %s\n", goodHash, msiName, goodHash, msiName),
			wantErrPart: "duplicate checksum",
		},
		{
			name:        "invalid hex checksum",
			sums:        fmt.Sprintf("%s  %s\n", strings.Repeat("z", 64), msiName),
			wantErrPart: "invalid checksum",
		},
		{
			name:        "signature verifier error",
			sums:        fmt.Sprintf("%s  %s\n", goodHash, msiName),
			verifyErr:   errors.New("untrusted signer"),
			wantErrPart: "signature verification failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newReleaseServer(t, map[string][]byte{
				sumsFileName:   []byte(tc.sums),
				bundleFileName: []byte(`{"bundle":true}`),
				msiName:        msiContent,
			})

			dir := filepath.Join(t.TempDir(), "updates")
			var installCalled atomic.Bool
			u := &Updater{
				Dir:     dir,
				Current: "1.1.0",
				HTTP:    srv.Client(),
				Logger:  slog.New(slog.DiscardHandler),
				Verifier: func(_, _ []byte, _ string) error {
					return tc.verifyErr
				},
				Install: func(_ context.Context, _, _ string) error {
					installCalled.Store(true)
					return nil
				},
			}

			err := u.Run(context.Background(), api.ClientUpdate{
				Version:    "1.2.0",
				ReleaseURL: srv.URL + "/",
			})
			if err == nil {
				t.Fatalf("Run succeeded, want error containing %q", tc.wantErrPart)
			}
			if !strings.Contains(err.Error(), tc.wantErrPart) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantErrPart)
			}
			if installCalled.Load() {
				t.Error("Install was called despite verification failure")
			}

			verDir := filepath.Join(dir, "1.2.0")
			if _, statErr := os.Stat(verDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("downloaded version dir %q still exists after failure (err=%v)", verDir, statErr)
			}

			st := u.State()
			if st.Phase != PhaseFailed {
				t.Errorf("state phase = %q, want %q", st.Phase, PhaseFailed)
			}
			if !strings.Contains(st.Error, tc.wantErrPart) {
				t.Errorf("state error = %q, want substring %q", st.Error, tc.wantErrPart)
			}
		})
	}
}

func TestUpdaterRefusesDevAndNonUpgrade(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tests := []struct {
		name    string
		current string
		target  string
	}{
		{name: "dev build", current: "", target: "1.2.0"},
		{name: "invalid current", current: "dev", target: "1.2.0"},
		{name: "downgrade", current: "1.2.0", target: "1.1.0"},
		{name: "same version", current: "1.2.0", target: "1.2.0"},
		{name: "prerelease downgrade", current: "1.2.0", target: "1.2.0-rc.1"},
		{name: "invalid target", current: "1.1.0", target: "not-a-semver"},
		{name: "empty target", current: "1.1.0", target: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			var installCalled atomic.Bool
			u := &Updater{
				Dir:     t.TempDir(),
				Current: tc.current,
				HTTP:    srv.Client(),
				Logger:  slog.New(slog.DiscardHandler),
				Verifier: func(_, _ []byte, _ string) error {
					return nil
				},
				Install: func(_ context.Context, _, _ string) error {
					installCalled.Store(true)
					return nil
				},
			}

			err := u.Run(context.Background(), api.ClientUpdate{
				Version:    tc.target,
				ReleaseURL: srv.URL + "/",
			})
			if err == nil {
				t.Fatalf("Run(%s -> %s) succeeded, want error", tc.current, tc.target)
			}
			if hits.Load() != 0 {
				t.Errorf("server received %d requests, want 0", hits.Load())
			}
			if installCalled.Load() {
				t.Error("Install should not be called")
			}
		})
	}
}

func TestUpdaterReleaseURLValidationAndHTTPSRedirect(t *testing.T) {
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("plaintext"))
	}))
	defer plainSrv.Close()

	redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainSrv.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirectSrv.Close()

	tests := []struct {
		name       string
		releaseURL string
		client     *http.Client
	}{
		{name: "http scheme", releaseURL: "http://example.com/releases/v1.2.0/", client: redirectSrv.Client()},
		{name: "missing trailing slash", releaseURL: "https://example.com/releases/v1.2.0", client: redirectSrv.Client()},
		{name: "empty url", releaseURL: "", client: redirectSrv.Client()},
		{name: "query string", releaseURL: "https://example.com/releases/?a=1/", client: redirectSrv.Client()},
		{name: "redirect to http", releaseURL: redirectSrv.URL + "/", client: redirectSrv.Client()},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u := &Updater{
				Dir:      t.TempDir(),
				Current:  "1.1.0",
				HTTP:     tc.client,
				Logger:   slog.New(slog.DiscardHandler),
				Verifier: func(_, _ []byte, _ string) error { return nil },
				Install:  func(_ context.Context, _, _ string) error { return nil },
			}
			err := u.Run(context.Background(), api.ClientUpdate{
				Version:    "1.2.0",
				ReleaseURL: tc.releaseURL,
			})
			if err == nil {
				t.Fatalf("Run(%q) succeeded, want error", tc.releaseURL)
			}
			if u.State().Phase != PhaseFailed {
				t.Errorf("state phase = %q, want %q", u.State().Phase, PhaseFailed)
			}
		})
	}
}

func TestUpdaterSizeLimits(t *testing.T) {
	msiName := "opensase-1.2.0-x64.msi"
	smallMSI := []byte("small-msi")
	validSums := fmt.Appendf(nil, "%s  %s\n", sha256Hex(smallMSI), msiName)
	validBundle := []byte(`{"ok":true}`)

	tests := []struct {
		name        string
		handler     http.HandlerFunc
		maxMSIBytes int64
	}{
		{
			name: "SHA256SUMS over 64 KiB",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if strings.TrimPrefix(r.URL.Path, "/") == sumsFileName {
					_, _ = w.Write(bytes.Repeat([]byte("a"), maxSumsBytes+1))
					return
				}
				http.NotFound(w, r)
			},
		},
		{
			name: "bundle over 1 MiB",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch strings.TrimPrefix(r.URL.Path, "/") {
				case sumsFileName:
					_, _ = w.Write(validSums)
				case bundleFileName:
					_, _ = w.Write(bytes.Repeat([]byte("b"), maxBundleBytes+1))
				default:
					http.NotFound(w, r)
				}
			},
		},
		{
			name:        "MSI streamed over limit",
			maxMSIBytes: 1024,
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch strings.TrimPrefix(r.URL.Path, "/") {
				case sumsFileName:
					_, _ = w.Write(validSums)
				case bundleFileName:
					_, _ = w.Write(validBundle)
				case msiName:
					// Flush chunked body without Content-Length to exercise LimitReader path.
					if fl, ok := w.(http.Flusher); ok {
						fl.Flush()
					}
					_, _ = w.Write(bytes.Repeat([]byte("m"), 2048))
				default:
					http.NotFound(w, r)
				}
			},
		},
		{
			name: "MSI Content-Length over 512 MiB",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch strings.TrimPrefix(r.URL.Path, "/") {
				case sumsFileName:
					_, _ = w.Write(validSums)
				case bundleFileName:
					_, _ = w.Write(validBundle)
				case msiName:
					w.Header().Set("Content-Length", strconv.FormatInt(defaultMaxMSIBytes+1, 10))
					w.WriteHeader(http.StatusOK)
				default:
					http.NotFound(w, r)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(tc.handler)
			defer srv.Close()

			dir := filepath.Join(t.TempDir(), "updates")
			u := &Updater{
				Dir:         dir,
				Current:     "1.1.0",
				HTTP:        srv.Client(),
				Logger:      slog.New(slog.DiscardHandler),
				maxMSIBytes: tc.maxMSIBytes,
				Verifier:    func(_, _ []byte, _ string) error { return nil },
				Install:     func(_ context.Context, _, _ string) error { return nil },
			}

			err := u.Run(context.Background(), api.ClientUpdate{
				Version:    "1.2.0",
				ReleaseURL: srv.URL + "/",
			})
			if err == nil {
				t.Fatalf("Run succeeded, want size limit error")
			}
			if !strings.Contains(err.Error(), "exceeds maximum size") {
				t.Errorf("error = %q, want substring 'exceeds maximum size'", err.Error())
			}
			if _, statErr := os.Stat(filepath.Join(dir, "1.2.0")); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("version directory should be removed on size limit failure")
			}
		})
	}
}

func TestUpdaterConcurrentRunRefused(t *testing.T) {
	msiContent := []byte("msi-data")
	msiName := "opensase-1.2.0-x64.msi"
	srv := newReleaseServer(t, map[string][]byte{
		sumsFileName:   fmt.Appendf(nil, "%s  %s\n", sha256Hex(msiContent), msiName),
		bundleFileName: []byte(`{"ok":true}`),
		msiName:        msiContent,
	})

	inVerify := make(chan struct{})
	release := make(chan struct{})
	u := &Updater{
		Dir:     t.TempDir(),
		Current: "1.1.0",
		HTTP:    srv.Client(),
		Logger:  slog.New(slog.DiscardHandler),
		Verifier: func(_, _ []byte, _ string) error {
			close(inVerify)
			<-release
			return nil
		},
		Install: func(_ context.Context, _, _ string) error {
			return nil
		},
	}

	up := api.ClientUpdate{Version: "1.2.0", ReleaseURL: srv.URL + "/"}
	var wg sync.WaitGroup
	var firstErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		firstErr = u.Run(context.Background(), up)
	}()

	<-inVerify
	if got := u.State().Phase; got != PhaseVerifying {
		t.Errorf("in-flight phase = %q, want %q", got, PhaseVerifying)
	}

	secondErr := u.Run(context.Background(), up)
	if !errors.Is(secondErr, ErrInProgress) {
		t.Errorf("concurrent Run error = %v, want ErrInProgress", secondErr)
	}
	if got := u.State().Phase; got != PhaseVerifying {
		t.Errorf("concurrent Run clobbered state phase to %q, want %q", got, PhaseVerifying)
	}

	close(release)
	wg.Wait()
	if firstErr != nil {
		t.Fatalf("first Run failed: %v", firstErr)
	}
}

func TestUpdaterSanitizesCredentialsInError(t *testing.T) {
	secret := "top-secret-password-999"
	u := &Updater{
		Dir:     t.TempDir(),
		Current: "1.1.0",
		HTTP:    &http.Client{Timeout: 500 * time.Millisecond},
		Logger:  slog.New(slog.DiscardHandler),
		Verifier: func(_, _ []byte, _ string) error {
			return nil
		},
		Install: func(_ context.Context, _, _ string) error {
			return nil
		},
	}

	err := u.Run(context.Background(), api.ClientUpdate{
		Version:    "1.2.0",
		ReleaseURL: fmt.Sprintf("https://alice:%s@127.0.0.1:1/releases/", secret),
	})
	if err == nil {
		t.Fatal("expected error for unreachable server")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("returned error leaked credentials: %q", err.Error())
	}
	if strings.Contains(u.State().Error, secret) {
		t.Errorf("state error leaked credentials: %q", u.State().Error)
	}
}

func TestInstallOtherPlatform(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("non-Windows behavior test")
	}
	if err := Install(context.Background(), "a.msi", "a.log"); err == nil {
		t.Fatal("Install on non-Windows succeeded, want error")
	}
}

func TestUpdaterCustomAssetAndOnState(t *testing.T) {
	if PhaseDone != "done" {
		t.Fatalf("PhaseDone = %q, want %q", PhaseDone, "done")
	}

	pkgContent := []byte("fake-linux-deb-package")
	pkgName := "opensase_1.4.0_amd64.deb"
	sumsContent := fmt.Appendf(nil, "%s  %s\n", sha256Hex(pkgContent), pkgName)
	bundleContent := []byte(`{"stub":"sigstore-bundle"}`)

	srv := newReleaseServer(t, map[string][]byte{
		sumsFileName:   sumsContent,
		bundleFileName: bundleContent,
		pkgName:        pkgContent,
	})

	dir := filepath.Join(t.TempDir(), "updates")
	var (
		installedPkg string
		phases       []string
	)
	var u *Updater
	u = &Updater{
		Dir:     dir,
		Current: "1.3.0",
		HTTP:    srv.Client(),
		Logger:  slog.New(slog.DiscardHandler),
		Asset: func(ver string) string {
			return fmt.Sprintf("opensase_%s_amd64.deb", ver)
		},
		Verifier: func(_, _ []byte, _ string) error {
			return nil
		},
		Install: func(_ context.Context, pkgPath, _ string) error {
			installedPkg = pkgPath
			return nil
		},
		OnState: func(st State) {
			// Calling State here proves OnState is invoked without holding u.mu.
			if got := u.State(); got.Phase != st.Phase {
				t.Errorf("OnState saw u.State().Phase = %q, want %q", got.Phase, st.Phase)
			}
			phases = append(phases, st.Phase)
		},
	}

	if err := u.Run(context.Background(), api.ClientUpdate{
		Version:    "1.4.0",
		ReleaseURL: srv.URL + "/",
	}); err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	wantPkg := filepath.Join(dir, "1.4.0", pkgName)
	if installedPkg != wantPkg {
		t.Errorf("Install pkgPath = %q, want %q", installedPkg, wantPkg)
	}

	wantPhases := []string{PhaseDownloading, PhaseVerifying, PhaseInstalling}
	if !slices.Equal(phases, wantPhases) {
		t.Errorf("OnState phases = %v, want %v", phases, wantPhases)
	}
	if got := u.State().Phase; got != PhaseInstalling {
		t.Errorf("final phase = %q, want %q (Run must not set PhaseDone)", got, PhaseInstalling)
	}
}

func TestUpdaterRefusesInvalidAssetName(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tests := []struct {
		name  string
		asset string
	}{
		{name: "empty", asset: ""},
		{name: "dot", asset: "."},
		{name: "dotdot", asset: ".."},
		{name: "forward slash", asset: "sub/opensase.deb"},
		{name: "leading slash", asset: "/etc/passwd"},
		{name: "parent traversal", asset: "../opensase.deb"},
		{name: "backslash", asset: `sub\opensase.deb`},
		{name: "null byte", asset: "opensase\x00.deb"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			var (
				installCalled atomic.Bool
				phases        []string
			)
			u := &Updater{
				Dir:      t.TempDir(),
				Current:  "1.3.0",
				HTTP:     srv.Client(),
				Logger:   slog.New(slog.DiscardHandler),
				Asset:    func(string) string { return tc.asset },
				Verifier: func(_, _ []byte, _ string) error { return nil },
				Install: func(_ context.Context, _, _ string) error {
					installCalled.Store(true)
					return nil
				},
				OnState: func(st State) {
					phases = append(phases, st.Phase)
				},
			}

			err := u.Run(context.Background(), api.ClientUpdate{
				Version:    "1.4.0",
				ReleaseURL: srv.URL + "/",
			})
			if err == nil {
				t.Fatalf("Run succeeded for invalid asset %q, want error", tc.asset)
			}
			if hits.Load() != 0 {
				t.Errorf("server received %d requests, want 0", hits.Load())
			}
			if installCalled.Load() {
				t.Error("Install was called for invalid asset")
			}
			wantPhases := []string{PhaseDownloading, PhaseFailed}
			if !slices.Equal(phases, wantPhases) {
				t.Errorf("OnState phases = %v, want %v", phases, wantPhases)
			}
		})
	}
}

func TestSanitizeError(t *testing.T) {
	if got := SanitizeError(nil); got != "" {
		t.Fatalf("SanitizeError(nil) = %q, want empty", got)
	}

	raw := errors.New("line 1\n\thttps://bob:secret@example.com/pkg\r\nline 2")
	got := SanitizeError(raw)
	if strings.Contains(got, "secret") {
		t.Errorf("SanitizeError leaked secret: %q", got)
	}
	if strings.ContainsAny(got, "\n\r\t") {
		t.Errorf("SanitizeError did not collapse whitespace: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]@example.com") {
		t.Errorf("SanitizeError = %q, want redacted host", got)
	}

	longMsg := strings.Repeat("é", 150) // 300 UTF-8 bytes
	trunc := SanitizeError(errors.New(longMsg))
	if len(trunc) > maxErrorLen {
		t.Errorf("len(trunc) = %d, want <= %d", len(trunc), maxErrorLen)
	}
	if !utf8.ValidString(trunc) {
		t.Errorf("truncated string is not valid UTF-8: %q", trunc)
	}
}
