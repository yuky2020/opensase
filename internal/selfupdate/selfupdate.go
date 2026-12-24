// Package selfupdate downloads, verifies, and installs signed Windows MSI releases (ADR-0043).
package selfupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/version"
)

// Phases reported by Updater.State.
const (
	PhaseIdle        = "idle"
	PhaseDownloading = "downloading"
	PhaseVerifying   = "verifying"
	PhaseInstalling  = "installing"
	PhaseDone        = "done"
	PhaseFailed      = "failed"
)

const (
	maxSumsBytes       = 64 * 1024         // 64 KiB
	maxBundleBytes     = 1 * 1024 * 1024   // 1 MiB
	defaultMaxMSIBytes = 512 * 1024 * 1024 // 512 MiB
	defaultHTTPTimeout = 60 * time.Second
	maxRedirects       = 10
	maxErrorLen        = 200

	sumsFileName   = "SHA256SUMS"
	bundleFileName = "SHA256SUMS.sigstore.json"
)

// ErrInProgress is returned by Run when another update attempt is already running.
var ErrInProgress = errors.New("update already in progress")

// State is a snapshot of the updater's current phase and outcome.
type State struct {
	Phase   string    `json:"phase"`
	Version string    `json:"version,omitempty"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at,omitzero"`
}

// Updater downloads, verifies, and installs OpenSASE release packages.
type Updater struct {
	Dir      string                                                   // per-machine directory for downloads (Windows: %ProgramData%\OpenSASE\updates)
	Current  string                                                   // running version (version.Release()), "" for dev builds
	HTTP     *http.Client                                             // default: 60 s timeout, TLS defaults, no proxy override
	Asset    func(version string) string                              // package file name for version; default: opensase-<v>-x64.msi
	Verifier func(sums, bundle []byte, version string) error          // default: NewVerifier(filepath.Join(Dir, "tuf"))
	Install  func(ctx context.Context, pkgPath, logPath string) error // default: platform installer
	OnState  func(State)                                              // called without the lock after each state change
	Now      func() time.Time
	Logger   *slog.Logger

	maxMSIBytes int64 // test override; 0 uses defaultMaxMSIBytes

	mu      sync.Mutex
	running bool
	state   State
}

// State returns a snapshot of the updater's current state.
func (u *Updater) State() State {
	u.mu.Lock()
	defer u.mu.Unlock()
	st := u.state
	if st.Phase == "" {
		st.Phase = PhaseIdle
	}
	return st
}

// Run performs one full update attempt: validates version and release URL, downloads
// SHA256SUMS, SHA256SUMS.sigstore.json, and the MSI into a protected per-version
// directory, verifies the Sigstore signature and MSI SHA-256 digest, and launches the
// platform installer.
func (u *Updater) Run(ctx context.Context, up api.ClientUpdate) error {
	u.mu.Lock()
	if u.running {
		u.mu.Unlock()
		return ErrInProgress
	}
	if u.Current == "" {
		u.mu.Unlock()
		return errors.New("self-update disabled for development builds")
	}
	cur, ok := version.Parse(u.Current)
	if !ok {
		u.mu.Unlock()
		return errors.New("invalid current version")
	}
	v, ok := version.Parse(up.Version)
	if !ok {
		u.mu.Unlock()
		return errors.New("invalid target version")
	}
	if !version.Newer(v, cur) {
		u.mu.Unlock()
		return errors.New("target version is not newer than running version")
	}
	if u.Dir == "" {
		u.mu.Unlock()
		return errors.New("update directory is required")
	}
	startState := State{Phase: PhaseDownloading, Version: v, At: u.now()}
	u.running = true
	u.state = startState
	onState := u.OnState
	u.mu.Unlock()
	if onState != nil {
		onState(startState)
	}

	defer func() {
		u.mu.Lock()
		u.running = false
		u.mu.Unlock()
	}()

	log := u.logger()
	baseURL, err := parseReleaseURL(up.ReleaseURL)
	if err != nil {
		return u.fail(v, err)
	}

	pkgName, err := u.assetName(v)
	if err != nil {
		return u.fail(v, err)
	}

	if err := secureDir(u.Dir); err != nil {
		return u.fail(v, err)
	}
	verDir := filepath.Join(u.Dir, v)
	if err := os.RemoveAll(verDir); err != nil {
		return u.fail(v, fmt.Errorf("clean version directory: %w", err))
	}
	if err := secureDir(verDir); err != nil {
		return u.fail(v, err)
	}
	cleanup := func() {
		_ = os.RemoveAll(verDir)
	}

	log.Info("downloading release update", "version", v)
	client := u.httpClient()

	sumsPath := filepath.Join(verDir, sumsFileName)
	sums, err := downloadToFile(ctx, client, baseURL.JoinPath(sumsFileName).String(), sumsPath, sumsFileName, maxSumsBytes, nil)
	if err != nil {
		cleanup()
		return u.fail(v, err)
	}

	bundlePath := filepath.Join(verDir, bundleFileName)
	bundleJSON, err := downloadToFile(ctx, client, baseURL.JoinPath(bundleFileName).String(), bundlePath, bundleFileName, maxBundleBytes, nil)
	if err != nil {
		cleanup()
		return u.fail(v, err)
	}

	pkgPath := filepath.Join(verDir, pkgName)
	pkgLimit := u.maxMSIBytes
	if pkgLimit <= 0 {
		pkgLimit = defaultMaxMSIBytes
	}
	pkgHash := sha256.New()
	if _, err := downloadToFile(ctx, client, baseURL.JoinPath(pkgName).String(), pkgPath, pkgName, pkgLimit, pkgHash); err != nil { //nolint:gosec // G125: v passed version.Parse and pkgName has no path separator
		cleanup()
		return u.fail(v, err)
	}

	u.setState(State{Phase: PhaseVerifying, Version: v, At: u.now()})
	log.Info("verifying release update", "version", v)

	verifier := u.Verifier
	if verifier == nil {
		verifier = NewVerifier(filepath.Join(u.Dir, "tuf"))
	}
	if err := verifier(sums, bundleJSON, v); err != nil {
		cleanup()
		return u.fail(v, fmt.Errorf("signature verification failed: %w", err))
	}

	wantHash, err := parseChecksum(sums, pkgName)
	if err != nil {
		cleanup()
		return u.fail(v, err)
	}
	var gotHash [sha256.Size]byte
	copy(gotHash[:], pkgHash.Sum(nil))
	if gotHash != wantHash {
		cleanup()
		return u.fail(v, errors.New("package checksum mismatch"))
	}

	u.setState(State{Phase: PhaseInstalling, Version: v, At: u.now()})
	logPath := filepath.Join(verDir, "install.log")
	log.Info("installing release update", "version", v, "package", pkgName)

	installer := u.Install
	if installer == nil {
		installer = Install
	}
	if err := installer(ctx, pkgPath, logPath); err != nil {
		return u.fail(v, fmt.Errorf("install failed: %w", err))
	}
	return nil
}

func (u *Updater) assetName(v string) (string, error) {
	if u.Asset == nil {
		return fmt.Sprintf("opensase-%s-x64.msi", v), nil
	}
	name := u.Asset(v)
	if !validAssetName(name) {
		return "", errors.New("invalid package file name")
	}
	return name, nil
}

func validAssetName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\\x00") || filepath.Base(name) != name {
		return false
	}
	return true
}

func (u *Updater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *Updater) logger() *slog.Logger {
	if u.Logger != nil {
		return u.Logger
	}
	return slog.Default()
}

func (u *Updater) setState(st State) {
	u.mu.Lock()
	u.state = st
	onState := u.OnState
	u.mu.Unlock()
	if onState != nil {
		onState(st)
	}
}

func (u *Updater) fail(v string, err error) error {
	msg := SanitizeError(err)
	u.setState(State{
		Phase:   PhaseFailed,
		Version: v,
		Error:   msg,
		At:      u.now(),
	})
	u.logger().Warn("self-update failed", "version", v, "err", msg)
	return errors.New(msg)
}

func (u *Updater) httpClient() *http.Client {
	var c http.Client
	if u.HTTP != nil {
		c = *u.HTTP
	} else {
		c.Timeout = defaultHTTPTimeout
	}
	origCheck := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("redirect to non-https URL refused")
		}
		if len(via) >= maxRedirects {
			return errors.New("stopped after 10 redirects")
		}
		if origCheck != nil {
			return origCheck(req, via)
		}
		return nil
	}
	return &c
}

func parseReleaseURL(raw string) (*url.URL, error) {
	if raw == "" || !strings.HasSuffix(raw, "/") {
		return nil, errors.New("release URL must end with /")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("invalid release URL")
	}
	if parsed.Scheme != "https" {
		return nil, errors.New("release URL must use https")
	}
	if parsed.Host == "" {
		return nil, errors.New("release URL missing host")
	}
	if !strings.HasSuffix(parsed.Path, "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("release URL must end with /")
	}
	return parsed, nil
}

func downloadToFile(ctx context.Context, client *http.Client, fileURL, destPath, name string, maxBytes int64, hashOut hash.Hash) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fileURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request for %s", name)
	}
	resp, err := client.Do(req) //nolint:gosec // G704: ReleaseURL scheme is validated as https and downloads are Sigstore-verified
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", name, unwrapURLError(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: HTTP %d", name, resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("%s exceeds maximum size", name)
	}

	f, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600) //nolint:gosec // G304: destPath is under Updater.Dir with validated version and fixed filename
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", name, err)
	}

	limited := io.LimitReader(resp.Body, maxBytes+1)
	var buf *bytes.Buffer
	var dst io.Writer
	if hashOut != nil {
		dst = io.MultiWriter(f, hashOut)
	} else {
		buf = &bytes.Buffer{}
		dst = io.MultiWriter(f, buf)
	}

	n, copyErr := io.Copy(dst, limited)
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(destPath)
		return nil, fmt.Errorf("read %s: %w", name, unwrapURLError(copyErr))
	}
	if closeErr != nil {
		_ = os.Remove(destPath)
		return nil, fmt.Errorf("write %s: %w", name, closeErr)
	}
	if n > maxBytes {
		_ = os.Remove(destPath)
		return nil, fmt.Errorf("%s exceeds maximum size", name)
	}
	if buf != nil {
		return buf.Bytes(), nil
	}
	return nil, nil
}

// parseChecksum extracts the single SHA-256 digest for wantName from a sha256sum file
// whose lines have the exact format "<64 hex>  <name>".
func parseChecksum(sums []byte, wantName string) ([sha256.Size]byte, error) {
	var want [sha256.Size]byte
	var found bool
	for _, raw := range strings.Split(string(sums), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if line == "" {
			continue
		}
		hexHash, name, ok := strings.Cut(line, "  ")
		if !ok || name != wantName {
			continue
		}
		if len(hexHash) != sha256.Size*2 {
			return [sha256.Size]byte{}, fmt.Errorf("invalid checksum length for %s", wantName)
		}
		decoded, err := hex.DecodeString(hexHash)
		if err != nil || len(decoded) != sha256.Size {
			return [sha256.Size]byte{}, fmt.Errorf("invalid checksum for %s", wantName)
		}
		if found {
			return [sha256.Size]byte{}, fmt.Errorf("duplicate checksum entry for %s", wantName)
		}
		copy(want[:], decoded)
		found = true
	}
	if !found {
		return [sha256.Size]byte{}, fmt.Errorf("checksum not found for %s", wantName)
	}
	return want, nil
}

func unwrapURLError(err error) error {
	var ue *url.Error
	for errors.As(err, &ue) && ue.Err != nil {
		err = ue.Err
	}
	return err
}

// SanitizeError formats err as a single line of at most 200 bytes without URL credentials.
func SanitizeError(err error) string {
	if err == nil {
		return ""
	}
	s := unwrapURLError(err).Error()
	s = redactURLCredentials(s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxErrorLen {
		n := maxErrorLen
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	return s
}

func redactURLCredentials(s string) string {
	var b strings.Builder
	rest := s
	for {
		idx := strings.Index(rest, "://")
		if idx < 0 {
			b.WriteString(rest)
			return b.String()
		}
		b.WriteString(rest[:idx+3])
		rest = rest[idx+3:]
		end := strings.IndexAny(rest, "/ \t\r\n\"')];,")
		authority := rest
		if end >= 0 {
			authority = rest[:end]
		}
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			b.WriteString("[REDACTED]@")
			b.WriteString(authority[at+1:])
		} else {
			b.WriteString(authority)
		}
		if end < 0 {
			return b.String()
		}
		rest = rest[end:]
	}
}
