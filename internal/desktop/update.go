package desktop

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/yuky2020/opensase/internal/selfupdate"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/version"
)

const (
	autoUpdateInterval   = 10 * time.Minute
	autoUpdateRetryDelay = 6 * time.Hour
	phaseUnsupported     = "unsupported"
)

// Updater performs a verified self-update download, verification, and installation.
type Updater interface {
	Run(ctx context.Context, up api.ClientUpdate) error
	State() selfupdate.State
}

// UpdateResponse is the JSON payload returned by GET /v1/update and POST /v1/update/install.
type UpdateResponse struct {
	Available *api.ClientUpdate `json:"available"`
	State     selfupdate.State  `json:"state"`
}

func (d *Daemon) now() time.Time {
	if d.nowFn != nil {
		return d.nowFn()
	}
	return time.Now()
}

func (d *Daemon) availableUpdate() *api.ClientUpdate {
	cur, ok := version.Parse(d.currentVersion)
	if !ok {
		return nil
	}
	var st struct {
		Update *api.ClientUpdate `json:"update"`
	}
	if err := json.Unmarshal([]byte(d.eng.Status()), &st); err != nil || st.Update == nil {
		return nil
	}
	v, ok := version.Parse(st.Update.Version)
	if !ok || !version.Newer(v, cur) {
		return nil
	}
	cp := *st.Update
	cp.Version = v
	return &cp
}

func (d *Daemon) currentUpdateState() selfupdate.State {
	if d.updater == nil {
		return selfupdate.State{Phase: phaseUnsupported}
	}
	st := d.updater.State()
	d.updateMu.Lock()
	running := d.updateRunning
	ver := d.activeUpdateVer
	d.updateMu.Unlock()
	if running && (st.Phase == "" || st.Phase == selfupdate.PhaseIdle || st.Phase == selfupdate.PhaseFailed) {
		return selfupdate.State{Phase: selfupdate.PhaseDownloading, Version: ver}
	}
	return st
}

func (d *Daemon) handleUpdateStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, UpdateResponse{
		Available: d.availableUpdate(),
		State:     d.currentUpdateState(),
	})
}

func (d *Daemon) handleUpdateInstall(w http.ResponseWriter, r *http.Request) {
	if d.updater == nil {
		writeJSONError(w, http.StatusNotImplemented, "self-update is not supported on this platform")
		return
	}
	up := d.availableUpdate()
	if up == nil {
		writeJSONError(w, http.StatusConflict, "no update available")
		return
	}

	d.updateMu.Lock()
	if d.updateRunning || isUpdateActive(d.updater.State().Phase) {
		d.updateMu.Unlock()
		writeJSONError(w, http.StatusConflict, "update already in progress")
		return
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	d.updateRunning = true
	d.activeUpdateVer = up.Version
	d.updateCancel = cancel
	d.updateMu.Unlock()

	go func(target api.ClientUpdate) {
		defer cancel()
		err := d.updater.Run(ctx, target)
		doneAt := d.now()

		d.updateMu.Lock()
		d.updateRunning = false
		d.activeUpdateVer = ""
		d.updateCancel = nil
		d.recordUpdateResultLocked(target.Version, err, doneAt)
		d.updateMu.Unlock()

		if err != nil {
			d.log.Warn("self-update failed", "version", target.Version, "err", err)
		}
	}(*up)

	writeJSON(w, http.StatusAccepted, UpdateResponse{
		Available: up,
		State:     d.currentUpdateState(),
	})
}

func (d *Daemon) cancelActiveUpdate() {
	d.updateMu.Lock()
	cancel := d.updateCancel
	d.updateMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (d *Daemon) autoUpdateLoop(ctx context.Context) {
	ticker := time.NewTicker(autoUpdateInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.checkAutoUpdate(ctx)
		}
	}
}

// checkAutoUpdate runs one automatic update check and returns true if it started a run.
func (d *Daemon) checkAutoUpdate(ctx context.Context) bool {
	if d.updater == nil {
		return false
	}
	up := d.availableUpdate()
	if up == nil {
		return false
	}
	now := d.now()
	if !inUpdateWindow(up.AutoUpdate, now) {
		return false
	}

	d.updateMu.Lock()
	if !d.shouldAutoUpdateLocked(up.Version, now) {
		d.updateMu.Unlock()
		return false
	}
	runCtx, cancel := context.WithCancel(ctx)
	d.updateRunning = true
	d.activeUpdateVer = up.Version
	d.updateCancel = cancel
	d.updateMu.Unlock()

	defer cancel()
	d.log.Info("starting automatic self-update", "version", up.Version)
	err := d.updater.Run(runCtx, *up)
	doneAt := d.now()

	d.updateMu.Lock()
	d.updateRunning = false
	d.activeUpdateVer = ""
	d.updateCancel = nil
	d.recordUpdateResultLocked(up.Version, err, doneAt)
	d.updateMu.Unlock()

	if err != nil {
		d.log.Warn("automatic self-update failed", "version", up.Version, "err", err)
	}
	return true
}

func (d *Daemon) shouldAutoUpdateLocked(ver string, now time.Time) bool {
	if d.updateRunning {
		return false
	}
	if d.lastAutoVersion == ver && d.lastAutoDay == localDayKey(now) {
		return false
	}
	if d.lastFailVersion == ver && !d.lastFailAt.IsZero() && now.Sub(d.lastFailAt) < autoUpdateRetryDelay {
		return false
	}
	return true
}

func (d *Daemon) recordUpdateResultLocked(ver string, err error, now time.Time) {
	if err != nil {
		d.lastFailVersion = ver
		d.lastFailAt = now
		return
	}
	d.lastAutoVersion = ver
	d.lastAutoDay = localDayKey(now)
	if d.lastFailVersion == ver {
		d.lastFailVersion = ""
		d.lastFailAt = time.Time{}
	}
}

func isUpdateActive(phase string) bool {
	switch phase {
	case selfupdate.PhaseDownloading, selfupdate.PhaseVerifying, selfupdate.PhaseInstalling:
		return true
	default:
		return false
	}
}

func localDayKey(t time.Time) string {
	y, m, day := t.Date()
	return fmt.Sprintf("%04d-%02d-%02d", y, int(m), day)
}

// parseUpdateWindow parses an "HH:MM-HH:MM" maintenance window into start and end minutes
// since midnight in [0, 1440). Empty strings, "off", malformed values, and zero-length
// windows return ok=false.
func parseUpdateWindow(spec string) (startMin, endMin int, ok bool) {
	if len(spec) != 11 || spec[2] != ':' || spec[5] != '-' || spec[8] != ':' {
		return 0, 0, false
	}
	sh, ok1 := parseTwoDigits(spec[0:2])
	sm, ok2 := parseTwoDigits(spec[3:5])
	eh, ok3 := parseTwoDigits(spec[6:8])
	em, ok4 := parseTwoDigits(spec[9:11])
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return 0, 0, false
	}
	if sh > 23 || sm > 59 || eh > 23 || em > 59 {
		return 0, 0, false
	}
	startMin = sh*60 + sm
	endMin = eh*60 + em
	if startMin == endMin {
		return 0, 0, false
	}
	return startMin, endMin, true
}

func parseTwoDigits(s string) (int, bool) {
	if len(s) != 2 || s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9' {
		return 0, false
	}
	return int(s[0]-'0')*10 + int(s[1]-'0'), true
}

// inUpdateWindow reports whether t falls within the half-open local-time window
// [start, end) encoded by spec ("HH:MM-HH:MM"), supporting midnight wrap-around.
func inUpdateWindow(spec string, t time.Time) bool {
	startMin, endMin, ok := parseUpdateWindow(spec)
	if !ok {
		return false
	}
	nowMin := t.Hour()*60 + t.Minute()
	if startMin < endMin {
		return nowMin >= startMin && nowMin < endMin
	}
	return nowMin >= startMin || nowMin < endMin
}
