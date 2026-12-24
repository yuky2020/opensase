package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yuky2020/opensase/internal/selfupdate"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/version"
)

const (
	updateRequestTimeout    = 15 * time.Second
	updateDownloadTimeout   = 20 * time.Minute
	defaultUpdateRetryFloor = 30 * time.Second
	defaultUpdateRetryCap   = 15 * time.Minute
	updateTUFDir            = "tuf"
)

// CONTRACT-CHANGE-REQUEST: document ReportUpdate and DownloadUpdate in mobile/api.go (ADR-0065).

// ReportUpdate parses statusJSON as an api.ClientUpdateStatus, keeps a copy of the
// newest status, and signals the running tunnel to send it. It never accesses the network.
func (e *Engine) ReportUpdate(statusJSON string) error {
	var st api.ClientUpdateStatus
	if err := json.Unmarshal([]byte(statusJSON), &st); err != nil {
		return fmt.Errorf("mobile: report update: invalid JSON: %w", err)
	}
	if strings.TrimSpace(st.Phase) == "" {
		return errors.New("mobile: report update: phase is required")
	}

	e.updateMu.Lock()
	cp := st
	e.updateStatus = &cp
	e.updateSeq++
	e.updateMu.Unlock()

	if rs := e.running.Load(); rs != nil {
		rs.notifyUpdate()
	}
	return nil
}

func (e *Engine) getUpdateStatus() (*api.ClientUpdateStatus, uint64) {
	e.updateMu.Lock()
	defer e.updateMu.Unlock()
	if e.updateStatus == nil {
		return nil, 0
	}
	cp := *e.updateStatus
	return &cp, e.updateSeq
}

func (rs *runState) notifyUpdate() {
	if rs.updateNotify == nil {
		return
	}
	select {
	case rs.updateNotify <- struct{}{}:
	default:
	}
}

// updateStatusLoop sends the newest stored update status to POST /v1/update-status at
// tunnel start and after each change. It retries with backoff on temporary errors, skips a
// status refused with 400, and stops until the next start on 404 or 405.
func (e *Engine) updateStatusLoop(rs *runState) {
	defer rs.wg.Done()
	retryMin := e.updateRetryMin
	if retryMin <= 0 {
		retryMin = defaultUpdateRetryFloor
	}
	retryMax := e.updateRetryMax
	if retryMax <= 0 {
		retryMax = defaultUpdateRetryCap
	}
	if retryMax < retryMin {
		retryMax = retryMin
	}
	bo := backoff{min: retryMin, max: retryMax}

	var sentSeq uint64
	var outageLogged bool

	for {
		if rs.ctx.Err() != nil {
			return
		}
		st, seq := e.getUpdateStatus()
		if st == nil || seq == sentSeq {
			select {
			case <-rs.ctx.Done():
				return
			case <-rs.updateNotify:
				continue
			}
		}

		err := e.sendUpdateStatus(rs.ctx, rs, st)
		if err == nil {
			sentSeq = seq
			bo.reset()
			outageLogged = false
			continue
		}
		if rs.ctx.Err() != nil {
			return
		}

		var he *httpError
		if errors.As(err, &he) && (he.Status == http.StatusNotFound || he.Status == http.StatusMethodNotAllowed) {
			e.log.Info("update status endpoint not supported; stopping reports", "status", he.Status)
			return
		}

		if he != nil && he.Status == http.StatusBadRequest {
			// The same status would be refused again: wait for the next one.
			e.log.Warn("the Control Plane refused the update status", "err", err)
			sentSeq = seq
			continue
		}

		if !outageLogged {
			e.log.Warn("update status report failed", "err", err)
			outageLogged = true
		}
		// A newer status does not wait for the retry: phases change only a few times per update.
		retry := time.NewTimer(bo.next())
		select {
		case <-rs.ctx.Done():
			retry.Stop()
			return
		case <-rs.updateNotify:
			retry.Stop()
		case <-retry.C:
		}
	}
}

func (e *Engine) sendUpdateStatus(ctx context.Context, rs *runState, st *api.ClientUpdateStatus) error {
	u := joinURL(rs.id.resp.ControlURL, "/v1/update-status")
	reqCtx, cancel := context.WithTimeout(ctx, updateRequestTimeout)
	defer cancel()
	_, err := doJSON(reqCtx, rs.id.cp, http.MethodPost, u, nil, st, nil)
	return err
}

// DownloadUpdate downloads and verifies the Android APK for the update offered to the
// current identity into destDir, and returns the path of the verified file.
func (e *Engine) DownloadUpdate(destDir string) (string, error) {
	if !e.updateDownloading.CompareAndSwap(false, true) {
		return "", selfupdate.ErrInProgress
	}
	defer e.updateDownloading.Store(false)

	if !filepath.IsAbs(destDir) {
		return "", errors.New("mobile: update directory must be an absolute path")
	}
	destDir = filepath.Clean(destDir)
	if filepath.Dir(destDir) == destDir {
		return "", errors.New("mobile: update directory must not be the filesystem root")
	}

	id := e.en.Load()
	if id == nil {
		return "", errors.New("mobile: not enrolled")
	}
	up := id.update.Load()
	if up == nil {
		return "", errors.New("mobile: no update offered")
	}

	// Remove older version directories before starting, because selfupdate deletes only
	// the target version directory. Keep the Sigstore TUF cache.
	if err := cleanUpdateDir(destDir); err != nil {
		return "", err
	}

	current := e.updateVersion
	if current == "" {
		current = version.Release()
	}

	var pkgPath string
	u := &selfupdate.Updater{
		Dir:      destDir,
		Current:  current,
		HTTP:     e.updateHTTPClient(),
		Asset:    androidAPKName,
		Verifier: e.updateVerifier,
		Logger:   e.log,
		Install: func(_ context.Context, path, _ string) error {
			pkgPath = path
			return nil
		},
	}

	if err := u.Run(context.Background(), *up); err != nil {
		_ = cleanUpdateDir(destDir)
		return "", err
	}
	if pkgPath == "" {
		_ = cleanUpdateDir(destDir)
		return "", errors.New("mobile: update finished without a package path")
	}
	return pkgPath, nil
}

func (e *Engine) updateHTTPClient() *http.Client {
	if e.updateHTTP != nil {
		return e.updateHTTP
	}
	return &http.Client{Timeout: updateDownloadTimeout}
}

func androidAPKName(ver string) string {
	return fmt.Sprintf("opensase-%s-android.apk", ver)
}

// cleanUpdateDir deletes every entry in dir except the Sigstore TUF cache ("tuf").
// A missing directory is ignored because selfupdate creates it.
func cleanUpdateDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("mobile: read update directory: %w", err)
	}
	for _, entry := range entries {
		if entry.Name() == updateTUFDir {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
			return fmt.Errorf("mobile: clean update directory: %w", err)
		}
	}
	return nil
}
