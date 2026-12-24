package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/selfupdate"
	"github.com/yuky2020/opensase/pkg/api"
)

type fakeUpdater struct {
	mu      sync.Mutex
	state   selfupdate.State
	calls   []api.ClientUpdate
	runErr  error
	onRun   func(ctx context.Context, up api.ClientUpdate) error
	started chan struct{}
	release chan struct{}
}

func (f *fakeUpdater) Run(ctx context.Context, up api.ClientUpdate) error {
	f.mu.Lock()
	f.calls = append(f.calls, up)
	f.state = selfupdate.State{Phase: selfupdate.PhaseDownloading, Version: up.Version}
	started := f.started
	release := f.release
	onRun := f.onRun
	runErr := f.runErr
	f.mu.Unlock()

	if started != nil {
		select {
		case <-started:
		default:
			close(started)
		}
	}
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			f.mu.Lock()
			f.state = selfupdate.State{Phase: selfupdate.PhaseFailed, Version: up.Version, Error: ctx.Err().Error()}
			f.mu.Unlock()
			return ctx.Err()
		}
	}
	if onRun != nil {
		return onRun(ctx, up)
	}
	f.mu.Lock()
	if runErr != nil {
		f.state = selfupdate.State{Phase: selfupdate.PhaseFailed, Version: up.Version, Error: runErr.Error()}
	} else {
		f.state = selfupdate.State{Phase: selfupdate.PhaseInstalling, Version: up.Version}
	}
	f.mu.Unlock()
	return runErr
}

func (f *fakeUpdater) State() selfupdate.State {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.state.Phase == "" {
		return selfupdate.State{Phase: selfupdate.PhaseIdle}
	}
	return f.state
}

func (f *fakeUpdater) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeUpdater) setErr(err error) {
	f.mu.Lock()
	f.runErr = err
	f.mu.Unlock()
}

func (f *fakeUpdater) setState(st selfupdate.State) {
	f.mu.Lock()
	f.state = st
	f.mu.Unlock()
}

func setupUpdateTestDaemon(t *testing.T, statusJSON, curVer string, up Updater, nowFn func() time.Time) *Daemon {
	t.Helper()
	eng := &fakeEngine{enrolled: true, statusJSON: statusJSON}
	d, err := NewDaemon(Config{
		StateDir:       t.TempDir(),
		TUNName:        "test-tun0",
		NetworkType:    "ethernet",
		Logger:         slog.New(slog.DiscardHandler),
		Engine:         eng,
		NetworkManager: &fakeNetManager{},
		Updater:        up,
		CurrentVersion: curVer,
		Now:            nowFn,
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	return d
}

func TestUpdateStatusAvailableAndUnavailable(t *testing.T) {
	tests := []struct {
		name       string
		statusJSON string
		current    string
		updater    Updater
		wantAvail  string
		wantPhase  string
	}{
		{
			name:       "newer update available",
			statusJSON: `{"state":"connected","update":{"version":"1.2.0","releaseUrl":"https://example.com/v1.2.0/","autoUpdate":"02:00-04:00"}}`,
			current:    "1.1.0",
			updater:    &fakeUpdater{},
			wantAvail:  "1.2.0",
			wantPhase:  selfupdate.PhaseIdle,
		},
		{
			name:       "same version not available",
			statusJSON: `{"state":"connected","update":{"version":"1.2.0","releaseUrl":"https://example.com/v1.2.0/"}}`,
			current:    "1.2.0",
			updater:    &fakeUpdater{},
			wantAvail:  "",
			wantPhase:  selfupdate.PhaseIdle,
		},
		{
			name:       "older version not available",
			statusJSON: `{"state":"connected","update":{"version":"1.0.0","releaseUrl":"https://example.com/v1.0.0/"}}`,
			current:    "1.1.0",
			updater:    &fakeUpdater{},
			wantAvail:  "",
			wantPhase:  selfupdate.PhaseIdle,
		},
		{
			name:       "no update in status",
			statusJSON: `{"state":"connected"}`,
			current:    "1.1.0",
			updater:    &fakeUpdater{},
			wantAvail:  "",
			wantPhase:  selfupdate.PhaseIdle,
		},
		{
			name:       "dev build has no available update",
			statusJSON: `{"state":"connected","update":{"version":"1.2.0","releaseUrl":"https://example.com/v1.2.0/"}}`,
			current:    "",
			updater:    &fakeUpdater{},
			wantAvail:  "",
			wantPhase:  selfupdate.PhaseIdle,
		},
		{
			name:       "unsupported platform still reports available update",
			statusJSON: `{"state":"connected","update":{"version":"1.2.0","releaseUrl":"https://example.com/v1.2.0/"}}`,
			current:    "1.1.0",
			updater:    nil,
			wantAvail:  "1.2.0",
			wantPhase:  phaseUnsupported,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := setupUpdateTestDaemon(t, tc.statusJSON, tc.current, tc.updater, nil)
			req := httptest.NewRequest(http.MethodGet, "http://localhost/v1/update", nil)
			w := httptest.NewRecorder()
			d.Handler().ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
			}

			var resp UpdateResponse
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if tc.wantAvail == "" {
				if resp.Available != nil {
					t.Errorf("available = %+v, want nil", resp.Available)
				}
			} else {
				if resp.Available == nil || resp.Available.Version != tc.wantAvail {
					t.Errorf("available = %+v, want version %q", resp.Available, tc.wantAvail)
				}
			}
			if resp.State.Phase != tc.wantPhase {
				t.Errorf("state.phase = %q, want %q", resp.State.Phase, tc.wantPhase)
			}
		})
	}
}

func TestUpdateInstallStartsOnceAnd409WhenRunning(t *testing.T) {
	statusJSON := `{"state":"connected","update":{"version":"1.2.0","releaseUrl":"https://example.com/v1.2.0/"}}`
	up := &fakeUpdater{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	d := setupUpdateTestDaemon(t, statusJSON, "1.1.0", up, nil)

	// Any local non-admin user may trigger an update.
	req1 := httptest.NewRequest(http.MethodPost, "http://localhost/v1/update/install", nil).
		WithContext(withAdminOpAllowed(context.Background(), false))
	w1 := httptest.NewRecorder()
	d.Handler().ServeHTTP(w1, req1)
	if w1.Code != http.StatusAccepted {
		t.Fatalf("first install status = %d, want 202: %s", w1.Code, w1.Body.String())
	}

	select {
	case <-up.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for updater.Run to start")
	}

	// Second request while running must get 409 Conflict.
	req2 := httptest.NewRequest(http.MethodPost, "http://localhost/v1/update/install", nil)
	w2 := httptest.NewRecorder()
	d.Handler().ServeHTTP(w2, req2)
	if w2.Code != http.StatusConflict {
		t.Fatalf("concurrent install status = %d, want 409: %s", w2.Code, w2.Body.String())
	}

	// Bad Host header is still rejected with 403.
	reqBadHost := httptest.NewRequest(http.MethodPost, "http://localhost/v1/update/install", nil)
	reqBadHost.Host = "evil.example"
	wBadHost := httptest.NewRecorder()
	d.Handler().ServeHTTP(wBadHost, reqBadHost)
	if wBadHost.Code != http.StatusForbidden {
		t.Fatalf("bad host status = %d, want 403", wBadHost.Code)
	}

	close(up.release)
	deadline := time.Now().Add(2 * time.Second)
	for up.State().Phase != selfupdate.PhaseInstalling {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for Run to finish; phase = %q", up.State().Phase)
		}
		time.Sleep(10 * time.Millisecond)
	}

	if got := up.callCount(); got != 1 {
		t.Errorf("updater.Run called %d times, want 1", got)
	}
}

func TestUpdateInstallErrors(t *testing.T) {
	t.Run("501 when unsupported", func(t *testing.T) {
		statusJSON := `{"state":"connected","update":{"version":"1.2.0","releaseUrl":"https://example.com/v1.2.0/"}}`
		d := setupUpdateTestDaemon(t, statusJSON, "1.1.0", nil, nil)
		req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/update/install", nil)
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusNotImplemented {
			t.Fatalf("status = %d, want 501: %s", w.Code, w.Body.String())
		}
	})

	t.Run("409 when no update available", func(t *testing.T) {
		statusJSON := `{"state":"connected"}`
		d := setupUpdateTestDaemon(t, statusJSON, "1.1.0", &fakeUpdater{}, nil)
		req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/update/install", nil)
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409: %s", w.Code, w.Body.String())
		}
	})
}

func TestInUpdateWindow(t *testing.T) {
	at := func(hour, minute int) time.Time {
		return time.Date(2026, 12, 7, hour, minute, 0, 0, time.Local)
	}

	tests := []struct {
		name string
		spec string
		t    time.Time
		want bool
	}{
		{name: "empty disabled", spec: "", t: at(3, 0), want: false},
		{name: "off disabled", spec: "off", t: at(3, 0), want: false},
		{name: "same start and end disabled", spec: "02:00-02:00", t: at(2, 0), want: false},
		{name: "invalid hour", spec: "24:00-02:00", t: at(1, 0), want: false},
		{name: "invalid minute", spec: "02:60-04:00", t: at(3, 0), want: false},
		{name: "missing leading zero", spec: "2:00-4:00", t: at(3, 0), want: false},
		{name: "normal before start", spec: "02:00-04:00", t: at(1, 59), want: false},
		{name: "normal at start", spec: "02:00-04:00", t: at(2, 0), want: true},
		{name: "normal middle", spec: "02:00-04:00", t: at(3, 15), want: true},
		{name: "normal last minute", spec: "02:00-04:00", t: at(3, 59), want: true},
		{name: "normal at end", spec: "02:00-04:00", t: at(4, 0), want: false},
		{name: "wrap before start", spec: "23:00-02:00", t: at(22, 59), want: false},
		{name: "wrap at start", spec: "23:00-02:00", t: at(23, 0), want: true},
		{name: "wrap late evening", spec: "23:00-02:00", t: at(23, 59), want: true},
		{name: "wrap midnight", spec: "23:00-02:00", t: at(0, 0), want: true},
		{name: "wrap early morning", spec: "23:00-02:00", t: at(1, 59), want: true},
		{name: "wrap at end", spec: "23:00-02:00", t: at(2, 0), want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := inUpdateWindow(tc.spec, tc.t); got != tc.want {
				t.Errorf("inUpdateWindow(%q, %02d:%02d) = %v, want %v", tc.spec, tc.t.Hour(), tc.t.Minute(), got, tc.want)
			}
		})
	}
}

func TestAutoUpdateScheduleAndRetrySpacing(t *testing.T) {
	now := time.Date(2026, 12, 7, 22, 30, 0, 0, time.Local)
	nowFn := func() time.Time { return now }

	statusJSON := `{"state":"connected","update":{"version":"1.2.0","releaseUrl":"https://example.com/v1.2.0/","autoUpdate":"23:00-07:00"}}`
	up := &fakeUpdater{runErr: errors.New("temporary download failure")}
	d := setupUpdateTestDaemon(t, statusJSON, "1.1.0", up, nowFn)

	// 22:30 is outside 23:00-07:00.
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("ran outside maintenance window")
	}

	// 23:00 enters the wrap-around window; first attempt fails.
	now = time.Date(2026, 12, 7, 23, 0, 0, 0, time.Local)
	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("expected first attempt inside window")
	}
	if up.callCount() != 1 {
		t.Fatalf("calls = %d, want 1", up.callCount())
	}

	// 01:00 next calendar day is still inside 23:00-07:00, but only 2 hours after failure (< 6 h).
	now = time.Date(2026, 12, 8, 1, 0, 0, 0, time.Local)
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("retried before 6 hours elapsed after failure")
	}

	// 04:59 is 5h59m after failure (< 6 h).
	now = time.Date(2026, 12, 8, 4, 59, 0, 0, time.Local)
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("retried at 5h59m after failure")
	}

	// 05:00 is exactly 6 hours after failure: retry is allowed and now succeeds.
	up.setErr(nil)
	now = time.Date(2026, 12, 8, 5, 0, 0, 0, time.Local)
	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("expected retry 6 hours after failure")
	}
	if up.callCount() != 2 {
		t.Fatalf("calls = %d, want 2", up.callCount())
	}

	// Later on the same calendar day (2026-12-08 23:30): already succeeded once for 1.2.0 today.
	now = time.Date(2026, 12, 8, 23, 30, 0, 0, time.Local)
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("ran a second time for the same version on the same day")
	}

	// Next calendar day (2026-12-09 01:00): allowed again if still on 1.1.0.
	now = time.Date(2026, 12, 9, 1, 0, 0, 0, time.Local)
	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("expected run on the next day")
	}
	if up.callCount() != 3 {
		t.Fatalf("calls = %d, want 3", up.callCount())
	}
}
