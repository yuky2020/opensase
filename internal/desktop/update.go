package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/yuky2020/opensase/internal/selfupdate"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/version"
)

const (
	autoUpdateInterval   = 1 * time.Minute
	autoUpdateRetryDelay = 6 * time.Hour
	phaseUnsupported     = "unsupported"
)

type updateTrigger string

const (
	triggerUser     updateTrigger = "user"
	triggerWindow   updateTrigger = "window"
	triggerDeadline updateTrigger = "deadline"
)

var (
	errUpdateInProgress  = errors.New("update already in progress")
	errAutoUpdateSkipped = errors.New("automatic update not due")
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
	Request   *UpdateRequest    `json:"request,omitempty"`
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
	if cp.Request != nil {
		if cp.Request.ID == "" {
			cp.Request = nil
		} else {
			reqCopy := *cp.Request
			cp.Request = &reqCopy
		}
	}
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
	timedOut := d.installTimedOut
	stuckVer := d.stuckInstallVer
	stuckErr := d.stuckInstallErr
	d.updateMu.Unlock()
	if running && (st.Phase == "" || st.Phase == selfupdate.PhaseIdle || st.Phase == selfupdate.PhaseFailed) {
		return selfupdate.State{Phase: selfupdate.PhaseDownloading, Version: ver}
	}
	if !running && timedOut && st.Phase == selfupdate.PhaseInstalling {
		return selfupdate.State{Phase: selfupdate.PhaseFailed, Version: stuckVer, Error: stuckErr}
	}
	return st
}

func (d *Daemon) handleUpdateStatus(w http.ResponseWriter, _ *http.Request) {
	up := d.availableUpdate()
	now := d.now()

	d.updateMu.Lock()
	timeoutReport := d.expireStuckInstallLocked(now)
	if !d.updateRunning && up != nil && up.Request != nil {
		if d.syncRequestLocked(up.Request, now) {
			if err := d.saveUpdateRequestStateLocked(); err != nil {
				d.log.Warn("save update request state failed", "err", err)
			}
		}
	}
	reqInfo := d.buildUpdateRequestLocked(up, now)
	d.updateMu.Unlock()

	if timeoutReport != nil {
		d.reportUpdate(*timeoutReport)
	}

	writeJSON(w, http.StatusOK, UpdateResponse{
		Available: up,
		State:     d.currentUpdateState(),
		Request:   reqInfo,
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

	_, err := d.startUpdate(context.WithoutCancel(r.Context()), *up, triggerUser)
	if err != nil {
		if errors.Is(err, errUpdateInProgress) {
			writeJSONError(w, http.StatusConflict, errUpdateInProgress.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	d.updateMu.Lock()
	reqInfo := d.buildUpdateRequestLocked(up, d.now())
	d.updateMu.Unlock()

	writeJSON(w, http.StatusAccepted, UpdateResponse{
		Available: up,
		State:     d.currentUpdateState(),
		Request:   reqInfo,
	})
}

// startUpdate is the single entry point for user, window, and deadline update starts.
// It counts any open request attempt, saves the state file before starting Updater.Run,
// and reports phase changes while the run is active (ADR-0065).
func (d *Daemon) startUpdate(ctx context.Context, up api.ClientUpdate, trigger updateTrigger) (<-chan struct{}, error) {
	if d.updater == nil {
		return nil, errors.New("self-update is not supported on this platform")
	}
	d.reconcileUpdateStartup()

	now := d.now()
	hasRequest := up.Request != nil && up.Request.ID != ""
	var reqID string
	if hasRequest {
		reqID = up.Request.ID
	}

	d.updateMu.Lock()
	timeoutReport := d.expireStuckInstallLocked(now)

	if d.updateRunning || d.reqState.Installing != "" || (!d.installTimedOut && isUpdateActive(d.updater.State().Phase)) {
		d.updateMu.Unlock()
		if timeoutReport != nil {
			d.reportUpdate(*timeoutReport)
		}
		return nil, errUpdateInProgress
	}

	prevState := d.reqState

	if hasRequest {
		d.syncRequestLocked(up.Request, now)
		if trigger != triggerUser && !d.canAutoAttemptRequestLocked(now) {
			d.reqState = prevState
			d.updateMu.Unlock()
			if timeoutReport != nil {
				d.reportUpdate(*timeoutReport)
			}
			return nil, errAutoUpdateSkipped
		}
	} else {
		d.clearRequestLocked()
	}

	if trigger == triggerWindow && !d.shouldAutoUpdateLocked(up.Version, now) {
		d.reqState = prevState
		d.updateMu.Unlock()
		if timeoutReport != nil {
			d.reportUpdate(*timeoutReport)
		}
		return nil, errAutoUpdateSkipped
	}

	// Keep the synced request values so a shutdown during download can undo this attempt.
	syncedAttempts := d.reqState.Attempts
	syncedLastAttempt := d.reqState.LastAttempt
	syncedLastError := d.reqState.LastError

	if hasRequest {
		d.reqState.Attempts++
		d.reqState.LastAttempt = now.UTC()
		d.reqState.LastError = ""
	}
	d.reqState.Installing = up.Version

	if err := d.saveUpdateRequestStateLocked(); err != nil {
		if trigger != triggerUser {
			d.reqState = prevState
			d.updateMu.Unlock()
			if timeoutReport != nil {
				d.reportUpdate(*timeoutReport)
			}
			d.log.Warn("cannot save update state; skipping automatic update", "trigger", trigger, "version", up.Version, "err", err)
			return nil, err
		}
		d.log.Warn("cannot save update state; starting user update anyway", "version", up.Version, "err", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	d.updateRunning = true
	d.activeUpdateVer = up.Version
	d.updateCancel = cancel
	d.updateDone = done
	d.installTimedOut = false
	d.stuckInstallVer = ""
	d.stuckInstallErr = ""
	d.updateMu.Unlock()

	if timeoutReport != nil {
		d.reportUpdate(*timeoutReport)
	}

	d.log.Info("starting self-update", "version", up.Version, "trigger", trigger)

	go func(target api.ClientUpdate) {
		defer close(done)
		defer cancel()

		var err error
		if runCtx.Err() != nil {
			err = runCtx.Err()
		} else {
			d.reportUpdate(api.ClientUpdateStatus{
				RequestID: reqID,
				Version:   target.Version,
				Phase:     api.UpdatePhaseDownloading,
			})

			pollStop := make(chan struct{})
			pollDone := make(chan struct{})
			pollInterval := d.updatePollInterval
			if pollInterval <= 0 {
				pollInterval = defaultUpdatePollInterval
			}
			go func() {
				defer close(pollDone)
				ticker := time.NewTicker(pollInterval)
				defer ticker.Stop()
				for {
					select {
					case <-pollStop:
						return
					case <-ticker.C:
						st := d.updater.State()
						if isUpdateActive(st.Phase) {
							d.reportUpdate(api.ClientUpdateStatus{
								RequestID: reqID,
								Version:   target.Version,
								Phase:     st.Phase,
							})
						}
					}
				}
			}()

			err = d.updater.Run(runCtx, target)
			close(pollStop)
			<-pollDone
		}
		doneAt := d.now()

		// A run stopped by daemon shutdown before the installer started is not a
		// package failure: clear Installing and do not count the attempt (ADR-0065).
		if err != nil && runCtx.Err() != nil {
			d.updateMu.Lock()
			d.updateRunning = false
			d.activeUpdateVer = ""
			d.updateCancel = nil
			d.updateDone = nil
			d.reqState.Installing = ""
			if hasRequest && d.reqState.RequestID == reqID {
				d.reqState.Attempts = syncedAttempts
				d.reqState.LastAttempt = syncedLastAttempt
				d.reqState.LastError = syncedLastError
			}
			if saveErr := d.saveUpdateRequestStateLocked(); saveErr != nil {
				d.log.Warn("save update state after shutdown cancel failed", "err", saveErr)
			}
			d.updateMu.Unlock()
			d.log.Info("self-update cancelled by shutdown", "version", target.Version)
			return
		}

		if err == nil {
			d.updateMu.Lock()
			d.updateRunning = false
			d.activeUpdateVer = ""
			d.updateCancel = nil
			d.updateDone = nil
			// Keep Installing set: the installer runs detached until the service restarts (ADR-0065).
			d.installStartedAt = doneAt
			d.recordUpdateResultLocked(target.Version, nil, doneAt)
			d.updateMu.Unlock()

			d.reportUpdate(api.ClientUpdateStatus{
				RequestID: reqID,
				Version:   target.Version,
				Phase:     api.UpdatePhaseInstalling,
			})
			return
		}

		errMsg := cleanUpdateError(err)
		d.updateMu.Lock()
		d.updateRunning = false
		d.activeUpdateVer = ""
		d.updateCancel = nil
		d.updateDone = nil
		d.reqState.Installing = ""
		d.installStartedAt = time.Time{}
		d.reqState.LastError = errMsg
		if hasRequest && d.reqState.RequestID == reqID {
			d.reqState.LastAttempt = doneAt.UTC()
		}
		d.recordUpdateResultLocked(target.Version, err, doneAt)
		if saveErr := d.saveUpdateRequestStateLocked(); saveErr != nil {
			d.log.Warn("save failed update state failed", "err", saveErr)
		}
		d.updateMu.Unlock()

		d.log.Warn("self-update failed", "version", target.Version, "trigger", trigger, "err", errMsg)
		d.reportUpdate(api.ClientUpdateStatus{
			RequestID: reqID,
			Version:   target.Version,
			Phase:     api.UpdatePhaseFailed,
			Error:     errMsg,
		})
	}(up)

	return done, nil
}

func (d *Daemon) cancelActiveUpdate() {
	d.updateMu.Lock()
	cancel := d.updateCancel
	done := d.updateDone
	d.updateMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

func (d *Daemon) autoUpdateLoop(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	// Run the first check soon after start instead of waiting a full interval (ADR-0065).
	d.checkAutoUpdate(ctx)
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
	d.reconcileUpdateStartup()

	up := d.availableUpdate()
	now := d.now()

	d.updateMu.Lock()
	timeoutReport := d.expireStuckInstallLocked(now)

	if d.updateRunning || d.reqState.Installing != "" {
		d.updateMu.Unlock()
		if timeoutReport != nil {
			d.reportUpdate(*timeoutReport)
		}
		return false
	}

	if up == nil || up.Request == nil {
		// No open request any more: clear persisted request fields (ADR-0065).
		hadReq, changed := d.clearRequestLocked()
		if changed {
			if err := d.saveUpdateRequestStateLocked(); err != nil {
				d.log.Warn("save cleared update request state failed", "err", err)
			}
		}

		var trigger updateTrigger
		if up != nil && inUpdateWindow(up.AutoUpdate, now) && d.shouldAutoUpdateLocked(up.Version, now) {
			trigger = triggerWindow
		}
		needIdleReport := trigger == "" && timeoutReport == nil &&
			(d.lastReportJSON == "" || (hadReq && d.lastReportedPhase == api.UpdatePhaseWaiting))
		d.updateMu.Unlock()

		if timeoutReport != nil {
			d.reportUpdate(*timeoutReport)
		}
		if trigger != "" {
			done, err := d.startUpdate(ctx, *up, trigger)
			if err != nil {
				return false
			}
			<-done
			return true
		}
		if needIdleReport {
			d.reportUpdate(api.ClientUpdateStatus{Phase: api.UpdatePhaseIdle})
		}
		return false
	}

	// An administrator update request is open for an available newer version (ADR-0065).
	if d.syncRequestLocked(up.Request, now) {
		if err := d.saveUpdateRequestStateLocked(); err != nil {
			d.log.Warn("save update request state failed", "err", err)
		}
	}

	deadline := computeInstallBy(d.reqState.FirstSeen, up.Request.PostponeHours, now)
	var trigger updateTrigger
	if d.canAutoAttemptRequestLocked(now) {
		switch {
		case !now.Before(deadline):
			trigger = triggerDeadline
		case inUpdateWindow(up.AutoUpdate, now) && d.shouldAutoUpdateLocked(up.Version, now):
			trigger = triggerWindow
		}
	}

	var statusReport *api.ClientUpdateStatus
	if trigger == "" {
		if d.reqState.LastError != "" || d.reqState.Attempts >= maxUpdateAttempts {
			statusReport = &api.ClientUpdateStatus{
				RequestID: up.Request.ID,
				Version:   up.Version,
				Phase:     api.UpdatePhaseFailed,
				Error:     d.reqState.LastError,
			}
		} else {
			statusReport = &api.ClientUpdateStatus{
				RequestID: up.Request.ID,
				Version:   up.Version,
				Phase:     api.UpdatePhaseWaiting,
				InstallBy: deadline,
			}
		}
	}
	d.updateMu.Unlock()

	if timeoutReport != nil {
		d.reportUpdate(*timeoutReport)
	}
	if trigger != "" {
		done, err := d.startUpdate(ctx, *up, trigger)
		if err != nil {
			if !errors.Is(err, errUpdateInProgress) && !errors.Is(err, errAutoUpdateSkipped) {
				d.updateMu.Lock()
				hasErr := d.reqState.LastError != ""
				d.updateMu.Unlock()
				if !hasErr {
					d.reportUpdate(api.ClientUpdateStatus{
						RequestID: up.Request.ID,
						Version:   up.Version,
						Phase:     api.UpdatePhaseWaiting,
						InstallBy: deadline,
					})
				}
			}
			return false
		}
		<-done
		return true
	}
	if statusReport != nil {
		d.reportUpdate(*statusReport)
	}
	return false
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
