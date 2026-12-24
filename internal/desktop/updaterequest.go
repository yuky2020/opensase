package desktop

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/version"
)

const (
	updateRequestFileName     = "update-request.json"
	maxUpdateStateBytes       = 64 * 1024 // 64 KiB
	maxPostponeHours          = 24
	maxUpdateAttempts         = 3
	installStuckTimeout       = 15 * time.Minute
	defaultUpdatePollInterval = 2 * time.Second
	maxUpdateErrorBytes       = 200
	errInstallerDidNotFinish  = "the installer did not finish"
)

// updateRequestState is saved in update-request.json so an administrator's
// update request and any running installer survive a daemon restart (ADR-0065).
type updateRequestState struct {
	RequestID   string    `json:"requestId,omitempty"`
	FirstSeen   time.Time `json:"firstSeen,omitzero"`
	Attempts    int       `json:"attempts,omitempty"`
	LastAttempt time.Time `json:"lastAttempt,omitzero"`
	LastError   string    `json:"lastError,omitempty"`
	Installing  string    `json:"installing,omitempty"` // version whose installer was started, "" if none
}

// UpdateRequest describes an open administrator update request in GET /v1/update (ADR-0065).
type UpdateRequest struct {
	ID        string    `json:"id"`
	InstallBy time.Time `json:"installBy"`
	Attempts  int       `json:"attempts"`
	Failed    bool      `json:"failed"`
}

func (d *Daemon) updateRequestPath() string {
	if d.cfg.StateDir == "" {
		return ""
	}
	return filepath.Join(d.cfg.StateDir, updateRequestFileName)
}

// loadUpdateRequestState reads update-request.json from path. A missing, empty,
// truncated, unreadable, or future-dated file is treated as no state (ADR-0065).
func loadUpdateRequestState(path string, now time.Time, log *slog.Logger) updateRequestState {
	if path == "" {
		return updateRequestState{}
	}
	warn := func(msg string, args ...any) {
		if log != nil {
			log.Warn(msg, args...)
		}
	}

	f, err := os.Open(path) //nolint:gosec // G304: state directory from daemon config and constant file name
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			warn("cannot read update request state; starting fresh", "err", err)
		}
		return updateRequestState{}
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() || info.Size() > maxUpdateStateBytes {
		warn("ignoring invalid update request state file")
		return updateRequestState{}
	}

	data, err := io.ReadAll(io.LimitReader(f, maxUpdateStateBytes+1))
	if err != nil || len(data) > maxUpdateStateBytes {
		warn("cannot read update request state; starting fresh", "err", err)
		return updateRequestState{}
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return updateRequestState{}
	}

	var st updateRequestState
	if err := json.Unmarshal(data, &st); err != nil {
		warn("ignoring corrupt update request state", "err", err)
		return updateRequestState{}
	}
	if st.Attempts < 0 {
		warn("ignoring update request state with negative attempts")
		return updateRequestState{}
	}
	if (!st.FirstSeen.IsZero() && st.FirstSeen.After(now)) ||
		(!st.LastAttempt.IsZero() && st.LastAttempt.After(now)) {
		warn("ignoring update request state from the future")
		return updateRequestState{}
	}

	if !st.FirstSeen.IsZero() {
		st.FirstSeen = st.FirstSeen.UTC()
	}
	if !st.LastAttempt.IsZero() {
		st.LastAttempt = st.LastAttempt.UTC()
	}
	return st
}

// saveUpdateRequestState writes st to path with mode 0600 via a temp file in the
// same directory, fsync, and rename (ADR-0065).
func saveUpdateRequestState(path string, st updateRequestState) error {
	if path == "" {
		return errors.New("state directory is not set")
	}
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("marshal update request state: %w", err)
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+updateRequestFileName+".tmp*")
	if err != nil {
		return fmt.Errorf("create temp update request state: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod update request state: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write update request state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync update request state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close update request state: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename update request state: %w", err)
	}
	return nil
}

// Caller holds updateMu.
func (d *Daemon) saveUpdateRequestStateLocked() error {
	return saveUpdateRequestState(d.updateRequestPath(), d.reqState)
}

func clampPostponeHours(hours int) int {
	if hours < 0 {
		return 0
	}
	if hours > maxPostponeHours {
		return maxPostponeHours
	}
	return hours
}

// computeInstallBy returns firstSeen plus postponeHours clamped to 0..24.
// A zero or future firstSeen counts as now (ADR-0065).
func computeInstallBy(firstSeen time.Time, postponeHours int, now time.Time) time.Time {
	base := firstSeen
	if base.IsZero() || base.After(now) {
		base = now
	}
	return base.UTC().Add(time.Duration(clampPostponeHours(postponeHours)) * time.Hour)
}

// canInstall reports whether this daemon can install updates by itself: it needs
// an Updater and a release build (ADR-0065).
func (d *Daemon) canInstall() bool {
	if d.updater == nil {
		return false
	}
	_, ok := version.Parse(d.currentVersion)
	return ok
}

func cleanUpdateError(err error) string {
	if err == nil {
		return ""
	}
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) <= maxUpdateErrorBytes {
		return s
	}
	n := maxUpdateErrorBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// reportUpdate sends st to the engine for upload to the Control Plane (ADR-0065).
// InstallBy is sent only in phase waiting, and identical consecutive reports are skipped.
// Never call while holding updateMu.
func (d *Daemon) reportUpdate(st api.ClientUpdateStatus) {
	st.CanInstall = d.canInstall()
	if st.Phase != api.UpdatePhaseWaiting {
		st.InstallBy = time.Time{}
	} else if !st.InstallBy.IsZero() {
		st.InstallBy = st.InstallBy.UTC()
	}

	b, err := json.Marshal(st)
	if err != nil {
		d.log.Warn("marshal update status failed", "err", err)
		return
	}
	s := string(b)

	d.updateMu.Lock()
	if s == d.lastReportJSON {
		d.updateMu.Unlock()
		return
	}
	prevJSON := d.lastReportJSON
	prevPhase := d.lastReportedPhase
	d.lastReportJSON = s
	d.lastReportedPhase = st.Phase
	d.updateMu.Unlock()

	if err := d.eng.ReportUpdate(s); err != nil {
		d.log.Warn("report update status failed", "err", err)
		d.updateMu.Lock()
		if d.lastReportJSON == s {
			d.lastReportJSON = prevJSON
			d.lastReportedPhase = prevPhase
		}
		d.updateMu.Unlock()
	}
}

// reconcileUpdateStartup checks once at start whether a previous daemon run left
// Installing set, and reports done or failed (ADR-0065).
func (d *Daemon) reconcileUpdateStartup() {
	now := d.now()
	var report *api.ClientUpdateStatus

	d.updateMu.Lock()
	if d.updateStartupDone {
		d.updateMu.Unlock()
		return
	}
	d.updateStartupDone = true

	installing := d.reqState.Installing
	if installing != "" {
		reqID := d.reqState.RequestID
		cur, curOK := version.Parse(d.currentVersion)
		target, targetOK := version.Parse(installing)
		switch {
		case curOK && targetOK && !version.Newer(target, cur):
			// The running version is equal to or newer than the target we started installing.
			d.reqState = updateRequestState{}
			if err := d.saveUpdateRequestStateLocked(); err != nil {
				d.log.Warn("save cleared update state failed", "err", err)
			}
			report = &api.ClientUpdateStatus{
				RequestID: reqID,
				Version:   target,
				Phase:     api.UpdatePhaseDone,
			}
		case curOK && targetOK:
			// The running version is still older than the target: the installer failed.
			d.reqState.Installing = ""
			d.reqState.LastError = errInstallerDidNotFinish
			failAt := now
			if d.reqState.RequestID != "" {
				if d.reqState.LastAttempt.IsZero() {
					d.reqState.LastAttempt = now.UTC()
				}
				failAt = d.reqState.LastAttempt
			}
			d.lastFailVersion = target
			d.lastFailAt = failAt
			if err := d.saveUpdateRequestStateLocked(); err != nil {
				d.log.Warn("save failed update state failed", "err", err)
			}
			report = &api.ClientUpdateStatus{
				RequestID: reqID,
				Version:   target,
				Phase:     api.UpdatePhaseFailed,
				Error:     errInstallerDidNotFinish,
			}
		default:
			// Development build or invalid target version in state file: clear Installing.
			d.reqState.Installing = ""
			if err := d.saveUpdateRequestStateLocked(); err != nil {
				d.log.Warn("save update state failed", "err", err)
			}
		}
	}
	d.updateMu.Unlock()

	if report != nil {
		d.reportUpdate(*report)
	}
}

// expireStuckInstallLocked marks a detached installer in the same process as failed
// when 15 minutes pass without the service restarting (ADR-0065).
// Caller holds updateMu.
func (d *Daemon) expireStuckInstallLocked(now time.Time) *api.ClientUpdateStatus {
	if d.updateRunning || d.reqState.Installing == "" || d.installStartedAt.IsZero() {
		return nil
	}
	if d.installStartedAt.After(now) {
		d.installStartedAt = now
		return nil
	}
	if now.Sub(d.installStartedAt) < installStuckTimeout {
		return nil
	}

	ver := d.reqState.Installing
	reqID := d.reqState.RequestID
	startedAt := d.installStartedAt

	d.reqState.Installing = ""
	d.reqState.LastError = errInstallerDidNotFinish
	d.installStartedAt = time.Time{}
	d.installTimedOut = true
	d.stuckInstallVer = ver
	d.stuckInstallErr = errInstallerDidNotFinish
	d.lastFailVersion = ver
	d.lastFailAt = startedAt

	if err := d.saveUpdateRequestStateLocked(); err != nil {
		d.log.Warn("save timed-out update state failed", "err", err)
	}
	d.log.Warn("installer did not finish within timeout", "version", ver)
	return &api.ClientUpdateStatus{
		RequestID: reqID,
		Version:   ver,
		Phase:     api.UpdatePhaseFailed,
		Error:     errInstallerDidNotFinish,
	}
}

// syncRequestLocked records a new or replaced request and clamps timestamps that lie
// in the future after the clock moved back (ADR-0065).
// Caller holds updateMu.
func (d *Daemon) syncRequestLocked(req *api.ClientUpdateRequest, now time.Time) bool {
	if d.reqState.RequestID != req.ID {
		d.reqState.RequestID = req.ID
		d.reqState.FirstSeen = now.UTC()
		d.reqState.Attempts = 0
		d.reqState.LastAttempt = time.Time{}
		d.reqState.LastError = ""
		return true
	}
	changed := false
	if d.reqState.FirstSeen.IsZero() || d.reqState.FirstSeen.After(now) {
		d.reqState.FirstSeen = now.UTC()
		changed = true
	}
	if !d.reqState.LastAttempt.IsZero() && d.reqState.LastAttempt.After(now) {
		d.reqState.LastAttempt = now.UTC()
		changed = true
	}
	return changed
}

// clearRequestLocked clears request fields when there is no open request any more (ADR-0065).
// Caller holds updateMu.
func (d *Daemon) clearRequestLocked() (hadRequest, changed bool) {
	hadRequest = d.reqState.RequestID != ""
	if d.reqState.RequestID != "" ||
		!d.reqState.FirstSeen.IsZero() ||
		d.reqState.Attempts != 0 ||
		!d.reqState.LastAttempt.IsZero() ||
		d.reqState.LastError != "" {
		d.reqState.RequestID = ""
		d.reqState.FirstSeen = time.Time{}
		d.reqState.Attempts = 0
		d.reqState.LastAttempt = time.Time{}
		d.reqState.LastError = ""
		changed = true
	}
	return hadRequest, changed
}

// canAutoAttemptRequestLocked reports whether an automatic attempt is allowed for
// the open request: at most 3 attempts, 6 hours apart (ADR-0065).
// Caller holds updateMu.
func (d *Daemon) canAutoAttemptRequestLocked(now time.Time) bool {
	if d.reqState.Attempts >= maxUpdateAttempts {
		return false
	}
	if !d.reqState.LastAttempt.IsZero() && now.Sub(d.reqState.LastAttempt) < autoUpdateRetryDelay {
		return false
	}
	return true
}

// buildUpdateRequestLocked builds the request section of GET /v1/update (ADR-0065).
// Caller holds updateMu.
func (d *Daemon) buildUpdateRequestLocked(up *api.ClientUpdate, now time.Time) *UpdateRequest {
	if up == nil || up.Request == nil || up.Request.ID == "" {
		return nil
	}
	if d.reqState.RequestID == up.Request.ID {
		return &UpdateRequest{
			ID:        up.Request.ID,
			InstallBy: computeInstallBy(d.reqState.FirstSeen, up.Request.PostponeHours, now),
			Attempts:  d.reqState.Attempts,
			Failed:    !d.updateRunning && d.reqState.Installing == "" && d.reqState.Attempts >= maxUpdateAttempts,
		}
	}
	return &UpdateRequest{
		ID:        up.Request.ID,
		InstallBy: computeInstallBy(now, up.Request.PostponeHours, now),
		Attempts:  0,
		Failed:    false,
	}
}
