//go:build linux

package linuxupdate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/yuky2020/opensase/internal/selfupdate"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/version"
)

const (
	defaultHTTPTimeout    = 20 * time.Minute
	defaultPacmanLockPoll = 2 * time.Second
	defaultPacmanLockWait = 5 * time.Minute
)

// Config holds paths and hooks for Apply. Zero values use the Linux defaults.
type Config struct {
	RequestPath    string
	StatePath      string
	PackagesDir    string
	LockPath       string
	MarkerPath     string
	BinaryPath     string
	PacmanLockPath string
	PacmanLockPoll time.Duration
	PacmanLockWait time.Duration

	Current  string                                          // default: version.Release()
	HTTP     *http.Client                                    // default: 20 minute timeout
	Verifier func(sums, bundle []byte, version string) error // default: Sigstore verifier
	Run      CommandRunner                                   // default: fixed-dir exec without a shell
	LookPath func(name string) (string, error)               // default: fixed-dir lookup
	Now      func() time.Time                                // default: time.Now
	Logger   *slog.Logger                                    // default: slog.Default()
}

// Apply runs one update pass as the root updater service. It acquires an
// exclusive non-blocking lock, reads and deletes the request file, verifies
// package ownership, downloads and verifies the release package, installs it,
// and reports progress in the state file.
func Apply(ctx context.Context, cfg Config) error {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}

	requestPath := cfg.RequestPath
	if requestPath == "" {
		requestPath = DefaultRequestPath
	}
	statePath := cfg.StatePath
	if statePath == "" {
		statePath = DefaultStatePath
	}
	packagesDir := cfg.PackagesDir
	if packagesDir == "" {
		packagesDir = DefaultPackagesDir
	}
	lockPath := cfg.LockPath
	if lockPath == "" {
		lockPath = DefaultLockPath
	}
	markerPath := cfg.MarkerPath
	if markerPath == "" {
		markerPath = DefaultMarkerPath
	}
	binaryPath := cfg.BinaryPath
	if binaryPath == "" {
		binaryPath = DefaultBinaryPath
	}
	pacmanLockPath := cfg.PacmanLockPath
	if pacmanLockPath == "" {
		pacmanLockPath = DefaultPacmanLockPath
	}
	pacmanLockPoll := cfg.PacmanLockPoll
	if pacmanLockPoll <= 0 {
		pacmanLockPoll = defaultPacmanLockPoll
	}
	pacmanLockWait := cfg.PacmanLockWait
	if pacmanLockWait <= 0 {
		pacmanLockWait = defaultPacmanLockWait
	}
	curVer := cfg.Current
	if curVer == "" {
		curVer = version.Release()
	}
	httpClient := cfg.HTTP
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	runner := cfg.Run
	if runner == nil {
		runner = defaultCommandRunner
	}
	lookPath := cfg.LookPath
	if lookPath == nil {
		lookPath = lookupSystemTool
	}

	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil { //nolint:gosec // G301: state directory must allow opensased to read state.json
		return fmt.Errorf("create lock directory: %w", err)
	}
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: lock path comes from Config
	if err != nil {
		return fmt.Errorf("open lock file: %w", err)
	}
	defer lockFile.Close()

	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			log.Info("another update is already running")
			return nil
		}
		return fmt.Errorf("lock update file: %w", err)
	}
	defer func() {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
	}()

	req, err := readAndRemoveRequest(requestPath, now(), log)
	if err != nil {
		return err
	}
	if req == nil {
		return nil
	}

	stateVer := ""
	if v, ok := version.Parse(req.Version); ok {
		stateVer = v
	}
	fail := func(err error) error {
		msg := selfupdate.SanitizeError(err)
		if werr := writeState(statePath, updateState{
			ID:      req.ID,
			Phase:   selfupdate.PhaseFailed,
			Version: stateVer,
			Error:   msg,
			At:      now().UTC(),
		}); werr != nil {
			log.Warn("write failed update state failed", "err", werr)
		}
		return errors.New(msg)
	}

	format, err := readMarker(markerPath)
	if err != nil {
		return fail(fmt.Errorf("read package format: %w", err))
	}

	pmCfg := pkgManagerConfig{
		run:            runner,
		lookPath:       lookPath,
		pacmanLockPath: pacmanLockPath,
		pacmanLockPoll: pacmanLockPoll,
		pacmanLockWait: pacmanLockWait,
		now:            now,
	}
	if err := checkOwner(ctx, pmCfg, format, binaryPath); err != nil {
		return fail(err)
	}

	if err := os.MkdirAll(packagesDir, 0o700); err != nil {
		return fail(fmt.Errorf("create packages directory: %w", err))
	}
	if err := os.Chmod(packagesDir, 0o700); err != nil { //nolint:gosec // G302: packagesDir is a directory and needs owner execute (0700)
		return fail(fmt.Errorf("chmod packages directory: %w", err))
	}
	cleanOldPackageDirs(packagesDir, log)

	var wroteFailed bool
	u := &selfupdate.Updater{
		Dir:     packagesDir,
		Current: curVer,
		HTTP:    httpClient,
		Asset: func(ver string) string {
			return AssetName(format, ver)
		},
		Verifier: cfg.Verifier,
		Install: func(installCtx context.Context, pkgPath, _ string) error {
			installErr := installPackage(installCtx, pmCfg, format, pkgPath)
			_ = os.RemoveAll(filepath.Dir(pkgPath))
			return installErr
		},
		OnState: func(st selfupdate.State) {
			werr := writeState(statePath, updateState{
				ID:      req.ID,
				Phase:   st.Phase,
				Version: st.Version,
				Error:   st.Error,
				At:      st.At.UTC(),
			})
			if werr != nil {
				log.Warn("write update state failed", "phase", st.Phase, "err", werr)
				return
			}
			if st.Phase == selfupdate.PhaseFailed {
				wroteFailed = true
			}
		},
		Now:    now,
		Logger: log,
	}

	err = u.Run(ctx, api.ClientUpdate{
		Version:    req.Version,
		ReleaseURL: req.ReleaseURL,
	})
	if err != nil {
		if !wroteFailed {
			return fail(err)
		}
		return errors.New(selfupdate.SanitizeError(err))
	}

	doneVer := u.State().Version
	if doneVer == "" {
		doneVer = stateVer
	}
	if err := writeState(statePath, updateState{
		ID:      req.ID,
		Phase:   selfupdate.PhaseDone,
		Version: doneVer,
		At:      now().UTC(),
	}); err != nil {
		return fmt.Errorf("write done state: %w", err)
	}
	return nil
}

// cleanOldPackageDirs deletes previous version directories inside packagesDir
// while keeping the Sigstore TUF cache directory.
func cleanOldPackageDirs(packagesDir string, log *slog.Logger) {
	entries, err := os.ReadDir(packagesDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Warn("read packages directory failed", "dir", packagesDir, "err", err)
		}
		return
	}
	for _, entry := range entries {
		if entry.Name() == "tuf" {
			continue
		}
		p := filepath.Join(packagesDir, entry.Name())
		if err := os.RemoveAll(p); err != nil {
			log.Warn("remove old package entry failed", "path", p, "err", err)
		}
	}
}
