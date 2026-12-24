package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/selfupdate"
	"github.com/yuky2020/opensase/pkg/api"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{t: t}
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newUpdateRequestDaemon(t *testing.T, stateDir string, eng *fakeEngine, curVer string, up Updater, clk *fakeClock) *Daemon {
	t.Helper()
	var nowFn func() time.Time
	if clk != nil {
		nowFn = clk.now
	}
	d, err := NewDaemon(Config{
		StateDir:       stateDir,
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

func makeStatusJSON(t *testing.T, up *api.ClientUpdate) string {
	t.Helper()
	b, err := json.Marshal(struct {
		State  string            `json:"state"`
		Update *api.ClientUpdate `json:"update,omitempty"`
	}{
		State:  "connected",
		Update: up,
	})
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	return string(b)
}

func statusWithRequest(t *testing.T, ver, autoUpdate, reqID string, postponeHours int) string {
	t.Helper()
	return makeStatusJSON(t, &api.ClientUpdate{
		Version:    ver,
		ReleaseURL: "https://example.com/v" + ver + "/",
		AutoUpdate: autoUpdate,
		Request: &api.ClientUpdateRequest{
			ID:            reqID,
			PostponeHours: postponeHours,
		},
	})
}

func statusWithUpdate(t *testing.T, ver, autoUpdate string) string {
	t.Helper()
	return makeStatusJSON(t, &api.ClientUpdate{
		Version:    ver,
		ReleaseURL: "https://example.com/v" + ver + "/",
		AutoUpdate: autoUpdate,
	})
}

func decodeUpdateReports(t *testing.T, eng *fakeEngine) []api.ClientUpdateStatus {
	t.Helper()
	raw := eng.reportedUpdates()
	out := make([]api.ClientUpdateStatus, len(raw))
	for i, s := range raw {
		if err := json.Unmarshal([]byte(s), &out[i]); err != nil {
			t.Fatalf("unmarshal report %d (%q): %v", i, s, err)
		}
	}
	return out
}

func lastReportedPhase(eng *fakeEngine) string {
	raw := eng.reportedUpdates()
	if len(raw) == 0 {
		return ""
	}
	var st api.ClientUpdateStatus
	if err := json.Unmarshal([]byte(raw[len(raw)-1]), &st); err != nil {
		return ""
	}
	return st.Phase
}

func getUpdateResponse(t *testing.T, d *Daemon) UpdateResponse {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://localhost/v1/update", nil)
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /v1/update status = %d, want 200: %s", w.Code, w.Body.String())
	}
	var resp UpdateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal update response: %v", err)
	}
	return resp
}

func postUpdateInstall(d *Daemon) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/update/install", nil).
		WithContext(withAdminOpAllowed(context.Background(), false))
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)
	return w
}

func readStateFileOnDisk(t *testing.T, stateDir string) updateRequestState {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(stateDir, updateRequestFileName))
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	var st updateRequestState
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatalf("unmarshal state file: %v", err)
	}
	return st
}

func waitCond(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	if !waitCond(timeout, cond) {
		t.Fatalf("timed out waiting for %s", desc)
	}
}

func isDaemonUpdateRunning(d *Daemon) bool {
	d.updateMu.Lock()
	defer d.updateMu.Unlock()
	return d.updateRunning
}

// Review focus: missing, empty, truncated, or future state file counts as no state.
func TestUpdateRequestStateFileInvalidOrFuture(t *testing.T) {
	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name    string
		write   bool
		content string
	}{
		{name: "missing", write: false},
		{name: "empty", write: true, content: ""},
		{name: "truncated", write: true, content: `{"requestId":"req-1","firstSeen":"2026-12-24`},
		{name: "future firstSeen", write: true, content: `{"requestId":"req-1","firstSeen":"2026-12-25T12:00:00Z","attempts":2}`},
		{name: "future lastAttempt", write: true, content: `{"requestId":"req-1","firstSeen":"2026-12-24T10:00:00Z","attempts":1,"lastAttempt":"2026-12-25T00:00:00Z"}`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			if tc.write {
				if err := os.WriteFile(filepath.Join(stateDir, updateRequestFileName), []byte(tc.content), 0o600); err != nil {
					t.Fatalf("write state file: %v", err)
				}
			}

			clk := newFakeClock(baseTime)
			eng := &fakeEngine{
				enrolled:   true,
				statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 24),
			}
			up := &fakeUpdater{}
			d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", up, clk)

			if d.reqState != (updateRequestState{}) {
				t.Fatalf("loaded state = %+v, want zero state", d.reqState)
			}

			if d.checkAutoUpdate(context.Background()) {
				t.Fatal("should wait before deadline after starting from empty state")
			}
			resp := getUpdateResponse(t, d)
			if resp.Request == nil {
				t.Fatal("GET /v1/update request = nil, want open request")
			}
			if resp.Request.ID != "req-1" || resp.Request.Attempts != 0 || resp.Request.Failed {
				t.Fatalf("request = %+v, want id=req-1 attempts=0 failed=false", resp.Request)
			}
			wantDeadline := baseTime.Add(24 * time.Hour)
			if !resp.Request.InstallBy.Equal(wantDeadline) {
				t.Fatalf("installBy = %v, want %v", resp.Request.InstallBy, wantDeadline)
			}
		})
	}
}

// Review focus: request cancelled while waiting never installs, and clears saved request fields.
func TestUpdateRequestCancelledWhileWaiting(t *testing.T) {
	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	stateDir := t.TempDir()
	eng := &fakeEngine{
		enrolled:   true,
		statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 24),
	}
	up := &fakeUpdater{}
	d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", up, clk)

	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("started update before deadline")
	}

	// Verify state file permissions and saved request.
	statePath := filepath.Join(stateDir, updateRequestFileName)
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat state file: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode = %o, want 0600", info.Mode().Perm())
	}
	st := readStateFileOnDisk(t, stateDir)
	if st.RequestID != "req-1" || !st.FirstSeen.Equal(baseTime) {
		t.Fatalf("saved state = %+v, want req-1 at %v", st, baseTime)
	}

	// Cancel the request while the device waits.
	eng.setStatus(statusWithUpdate(t, "1.2.0", ""))
	clk.advance(25 * time.Hour) // past the old deadline

	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("installed after request was cancelled")
	}
	if up.callCount() != 0 {
		t.Fatalf("updater calls = %d, want 0", up.callCount())
	}

	st = readStateFileOnDisk(t, stateDir)
	if st.RequestID != "" || !st.FirstSeen.IsZero() || st.Attempts != 0 || !st.LastAttempt.IsZero() || st.LastError != "" {
		t.Fatalf("state after cancel = %+v, want request fields cleared", st)
	}

	resp := getUpdateResponse(t, d)
	if resp.Request != nil {
		t.Fatalf("GET /v1/update request = %+v, want nil after cancel", resp.Request)
	}

	reports := decodeUpdateReports(t, eng)
	if len(reports) != 2 {
		t.Fatalf("reports = %+v, want 2 (waiting, idle)", reports)
	}
	if reports[0].Phase != api.UpdatePhaseWaiting || !reports[0].InstallBy.Equal(baseTime.Add(24*time.Hour)) {
		t.Fatalf("report[0] = %+v, want waiting with installBy", reports[0])
	}
	if reports[1].Phase != api.UpdatePhaseIdle || !reports[1].InstallBy.IsZero() {
		t.Fatalf("report[1] = %+v, want idle without installBy", reports[1])
	}
}

// Already running the requested version must never install and must clear saved request fields.
func TestUpdateRequestAlreadyInstalledNeverInstalls(t *testing.T) {
	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	stateDir := t.TempDir()
	initial := updateRequestState{
		RequestID:   "req-1",
		FirstSeen:   baseTime.Add(-2 * time.Hour),
		Attempts:    1,
		LastAttempt: baseTime.Add(-1 * time.Hour),
		LastError:   "old error",
	}
	if err := saveUpdateRequestState(filepath.Join(stateDir, updateRequestFileName), initial); err != nil {
		t.Fatalf("save initial state: %v", err)
	}

	eng := &fakeEngine{
		enrolled:   true,
		statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 0),
	}
	up := &fakeUpdater{}
	d := newUpdateRequestDaemon(t, stateDir, eng, "1.2.0", up, clk)

	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("installed version that is already running")
	}
	if up.callCount() != 0 {
		t.Fatalf("updater calls = %d, want 0", up.callCount())
	}

	st := readStateFileOnDisk(t, stateDir)
	if st.RequestID != "" || !st.FirstSeen.IsZero() || st.Attempts != 0 || !st.LastAttempt.IsZero() || st.LastError != "" {
		t.Fatalf("state = %+v, want cleared request fields", st)
	}
	resp := getUpdateResponse(t, d)
	if resp.Available != nil || resp.Request != nil {
		t.Fatalf("GET /v1/update = %+v, want nil available and request", resp)
	}
}

// Review focus: replacing a request starts attempts and deadline again.
func TestUpdateRequestReplacedStartsFresh(t *testing.T) {
	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	stateDir := t.TempDir()
	eng := &fakeEngine{
		enrolled:   true,
		statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 0),
	}
	up := &fakeUpdater{runErr: errors.New("offline")}
	d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", up, clk)

	// Exhaust all 3 attempts on req-1.
	for i := range 3 {
		if !d.checkAutoUpdate(context.Background()) {
			t.Fatalf("attempt %d did not run", i+1)
		}
		clk.advance(6 * time.Hour)
	}
	if resp := getUpdateResponse(t, d); resp.Request == nil || !resp.Request.Failed || resp.Request.Attempts != 3 {
		t.Fatalf("req-1 after 3 failures: %+v", resp.Request)
	}

	// Replace with req-2 (12 h postpone) for 1.3.0.
	replaceAt := clk.now()
	eng.setStatus(statusWithRequest(t, "1.3.0", "", "req-2", 12))
	up.setErr(nil)

	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("req-2 started before its new deadline")
	}
	resp := getUpdateResponse(t, d)
	if resp.Request == nil || resp.Request.ID != "req-2" || resp.Request.Attempts != 0 || resp.Request.Failed {
		t.Fatalf("req-2 state = %+v, want id=req-2 attempts=0 failed=false", resp.Request)
	}
	if !resp.Request.InstallBy.Equal(replaceAt.Add(12 * time.Hour)) {
		t.Fatalf("req-2 installBy = %v, want %v", resp.Request.InstallBy, replaceAt.Add(12*time.Hour))
	}

	clk.advance(11*time.Hour + 59*time.Minute)
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("req-2 started 1 minute before deadline")
	}

	clk.advance(1 * time.Minute)
	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("req-2 did not start at its deadline")
	}
	if up.callCount() != 4 {
		t.Fatalf("updater calls = %d, want 4", up.callCount())
	}
	st := readStateFileOnDisk(t, stateDir)
	if st.RequestID != "req-2" || st.Attempts != 1 || st.Installing != "1.3.0" {
		t.Fatalf("req-2 state on disk = %+v, want req-2 attempts=1 installing=1.3.0", st)
	}
}

// Review focus: offline at deadline retries up to 3 attempts 6 hours apart, then stops
// automatic starts while "Update now" still works.
func TestUpdateRequestOfflineThreeAttemptsAndUserOverride(t *testing.T) {
	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	stateDir := t.TempDir()
	eng := &fakeEngine{
		enrolled:   true,
		statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 24),
	}
	up := &fakeUpdater{runErr: errors.New("network unreachable")}
	d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", up, clk)

	// Waiting before deadline; repeated ticks do not send duplicate reports.
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("ran before deadline")
	}
	clk.advance(1 * time.Minute)
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("ran before deadline")
	}
	if reps := decodeUpdateReports(t, eng); len(reps) != 1 || reps[0].Phase != api.UpdatePhaseWaiting {
		t.Fatalf("reports while waiting = %+v, want 1 waiting report", reps)
	}

	// 1 minute before deadline: still waiting.
	clk.set(baseTime.Add(23*time.Hour + 59*time.Minute))
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("ran 1 minute before deadline")
	}

	// Attempt 1 at deadline (+24 h): fails.
	clk.set(baseTime.Add(24 * time.Hour))
	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("attempt 1 did not run at deadline")
	}
	if up.callCount() != 1 {
		t.Fatalf("calls = %d, want 1", up.callCount())
	}
	st := readStateFileOnDisk(t, stateDir)
	if st.Attempts != 1 || st.Installing != "" || st.LastError != "network unreachable" {
		t.Fatalf("state after attempt 1 = %+v", st)
	}

	// 5 h 59 m later: still blocked by 6 h wait.
	clk.advance(5*time.Hour + 59*time.Minute)
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("retried before 6 hours")
	}

	// Attempt 2 at +6 h: fails.
	clk.advance(1 * time.Minute)
	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("attempt 2 did not run at +6 h")
	}
	if up.callCount() != 2 {
		t.Fatalf("calls = %d, want 2", up.callCount())
	}
	if resp := getUpdateResponse(t, d); resp.Request == nil || resp.Request.Attempts != 2 || resp.Request.Failed {
		t.Fatalf("request after attempt 2 = %+v, want attempts=2 failed=false", resp.Request)
	}

	// Attempt 3 at +6 h: fails, marking the request failed.
	clk.advance(6 * time.Hour)
	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("attempt 3 did not run at +6 h")
	}
	if up.callCount() != 3 {
		t.Fatalf("calls = %d, want 3", up.callCount())
	}
	if resp := getUpdateResponse(t, d); resp.Request == nil || resp.Request.Attempts != 3 || !resp.Request.Failed {
		t.Fatalf("request after attempt 3 = %+v, want attempts=3 failed=true", resp.Request)
	}

	// After 3 failures nothing starts automatically, even after 6 h or in a window.
	eng.setStatus(statusWithRequest(t, "1.2.0", "00:00-23:59", "req-1", 24))
	clk.advance(6 * time.Hour)
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("started automatically after 3 failures")
	}
	if up.callCount() != 3 {
		t.Fatalf("calls = %d, want 3", up.callCount())
	}

	// Verify InstallBy is only present on waiting reports.
	for i, rep := range decodeUpdateReports(t, eng) {
		if rep.Phase == api.UpdatePhaseWaiting && rep.InstallBy.IsZero() {
			t.Errorf("report[%d] waiting missing installBy", i)
		}
		if rep.Phase != api.UpdatePhaseWaiting && !rep.InstallBy.IsZero() {
			t.Errorf("report[%d] phase %q unexpectedly set installBy=%v", i, rep.Phase, rep.InstallBy)
		}
	}

	// User "Update now" still works after 3 failures and counts the attempt.
	up.setErr(nil)
	w := postUpdateInstall(d)
	if w.Code != http.StatusAccepted {
		t.Fatalf("user install status = %d, want 202: %s", w.Code, w.Body.String())
	}
	waitUntil(t, 2*time.Second, "user install completion", func() bool {
		return !isDaemonUpdateRunning(d)
	})
	if up.callCount() != 4 {
		t.Fatalf("calls after user override = %d, want 4", up.callCount())
	}
	st = readStateFileOnDisk(t, stateDir)
	if st.Attempts != 4 || st.Installing != "1.2.0" {
		t.Fatalf("state after user override = %+v, want attempts=4 installing=1.2.0", st)
	}
}

// Review focus: user "Update now" and deadline firing at the same time start only one run.
func TestUpdateRequestConcurrentUserAndDeadlineStartsOnce(t *testing.T) {
	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	stateDir := t.TempDir()
	eng := &fakeEngine{
		enrolled:   true,
		statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 0),
	}
	up := &fakeUpdater{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", up, clk)

	gate := make(chan struct{})
	httpCodeCh := make(chan int, 1)
	autoCh := make(chan bool, 1)

	go func() {
		<-gate
		httpCodeCh <- postUpdateInstall(d).Code
	}()
	go func() {
		<-gate
		autoCh <- d.checkAutoUpdate(context.Background())
	}()

	close(gate)

	select {
	case <-up.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for updater.Run to start")
	}

	// Give the losing caller a chance to hit the conflict while the run is active.
	time.Sleep(20 * time.Millisecond)
	close(up.release)

	httpCode := <-httpCodeCh
	autoStarted := <-autoCh

	waitUntil(t, 2*time.Second, "active run to finish", func() bool {
		return !isDaemonUpdateRunning(d)
	})

	if up.callCount() != 1 {
		t.Fatalf("updater calls = %d, want 1", up.callCount())
	}
	userWon := httpCode == http.StatusAccepted && !autoStarted
	deadlineWon := httpCode == http.StatusConflict && autoStarted
	if !userWon && !deadlineWon {
		t.Fatalf("unexpected outcome: httpCode=%d autoStarted=%v", httpCode, autoStarted)
	}

	st := readStateFileOnDisk(t, stateDir)
	if st.Attempts != 1 || st.Installing != "1.2.0" {
		t.Fatalf("state = %+v, want attempts=1 installing=1.2.0", st)
	}
}

// Restart after success reports done; restart after failure reports failed and retries after 6 hours.
func TestUpdateRequestRestartAfterSuccessAndFailure(t *testing.T) {
	t.Run("restart after success reports done", func(t *testing.T) {
		baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		clk := newFakeClock(baseTime)
		stateDir := t.TempDir()

		// Daemon 1 launches detached installer for 1.2.0.
		eng1 := &fakeEngine{
			enrolled:   true,
			statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 0),
		}
		d1 := newUpdateRequestDaemon(t, stateDir, eng1, "1.1.0", &fakeUpdater{}, clk)
		if !d1.checkAutoUpdate(context.Background()) {
			t.Fatal("daemon 1 did not start install")
		}
		if st := readStateFileOnDisk(t, stateDir); st.Installing != "1.2.0" {
			t.Fatalf("daemon 1 installing = %q, want 1.2.0", st.Installing)
		}

		// Daemon 2 restarts on 1.2.0 (equal to target) and reports done at start of Serve.
		clk.advance(1 * time.Minute)
		eng2 := &fakeEngine{
			enrolled:   true,
			statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 0),
		}
		d2 := newUpdateRequestDaemon(t, stateDir, eng2, "1.2.0", &fakeUpdater{}, clk)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		ctx, cancel := context.WithCancel(context.Background())
		serveErr := make(chan error, 1)
		go func() {
			serveErr <- d2.Serve(ctx, ln)
		}()

		waitUntil(t, 2*time.Second, "done report at start of Serve", func() bool {
			return len(eng2.reportedUpdates()) >= 1
		})
		// Give autoUpdateLoop's first check a moment to run and verify it does not overwrite done.
		time.Sleep(20 * time.Millisecond)
		cancel()
		if err := <-serveErr; err != nil {
			t.Fatalf("Serve error: %v", err)
		}

		reports := decodeUpdateReports(t, eng2)
		if len(reports) != 1 {
			t.Fatalf("reports = %+v, want single done report", reports)
		}
		r := reports[0]
		if r.Phase != api.UpdatePhaseDone || r.RequestID != "req-1" || r.Version != "1.2.0" || !r.CanInstall || !r.InstallBy.IsZero() {
			t.Fatalf("done report = %+v", r)
		}
		if st := readStateFileOnDisk(t, stateDir); st != (updateRequestState{}) {
			t.Fatalf("state after done = %+v, want cleared", st)
		}
	})

	t.Run("restart on newer version also reports done", func(t *testing.T) {
		baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		clk := newFakeClock(baseTime)
		stateDir := t.TempDir()
		if err := saveUpdateRequestState(filepath.Join(stateDir, updateRequestFileName), updateRequestState{
			RequestID:   "req-1",
			FirstSeen:   baseTime.Add(-1 * time.Hour),
			Attempts:    1,
			LastAttempt: baseTime.Add(-5 * time.Minute),
			Installing:  "1.2.0",
		}); err != nil {
			t.Fatalf("save state: %v", err)
		}

		eng := &fakeEngine{enrolled: true}
		d := newUpdateRequestDaemon(t, stateDir, eng, "1.3.0", &fakeUpdater{}, clk)
		d.reconcileUpdateStartup()

		reports := decodeUpdateReports(t, eng)
		if len(reports) != 1 || reports[0].Phase != api.UpdatePhaseDone || reports[0].Version != "1.2.0" {
			t.Fatalf("reports = %+v, want done for 1.2.0", reports)
		}
	})

	t.Run("restart after failure reports failed and waits 6 hours", func(t *testing.T) {
		baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		clk := newFakeClock(baseTime)
		stateDir := t.TempDir()

		// Daemon 1 launches detached installer for 1.2.0.
		eng1 := &fakeEngine{
			enrolled:   true,
			statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 0),
		}
		d1 := newUpdateRequestDaemon(t, stateDir, eng1, "1.1.0", &fakeUpdater{}, clk)
		if !d1.checkAutoUpdate(context.Background()) {
			t.Fatal("daemon 1 did not start install")
		}

		// Daemon 2 restarts still on 1.1.0 (installer rolled back).
		clk.advance(5 * time.Minute)
		eng2 := &fakeEngine{
			enrolled:   true,
			statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 0),
		}
		up2 := &fakeUpdater{}
		d2 := newUpdateRequestDaemon(t, stateDir, eng2, "1.1.0", up2, clk)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		ctx, cancel := context.WithCancel(context.Background())
		serveErr := make(chan error, 1)
		go func() {
			serveErr <- d2.Serve(ctx, ln)
		}()

		waitUntil(t, 2*time.Second, "failed report at start of Serve", func() bool {
			return len(eng2.reportedUpdates()) >= 1
		})
		time.Sleep(20 * time.Millisecond)
		cancel()
		if err := <-serveErr; err != nil {
			t.Fatalf("Serve error: %v", err)
		}

		reports := decodeUpdateReports(t, eng2)
		if len(reports) != 1 {
			t.Fatalf("reports = %+v, want 1 failed report", reports)
		}
		r := reports[0]
		if r.Phase != api.UpdatePhaseFailed || r.Error != errInstallerDidNotFinish || r.RequestID != "req-1" || r.Version != "1.2.0" || !r.CanInstall {
			t.Fatalf("failed report = %+v", r)
		}

		st := readStateFileOnDisk(t, stateDir)
		if st.Installing != "" || st.Attempts != 1 || st.LastError != errInstallerDidNotFinish {
			t.Fatalf("state after failed restart = %+v", st)
		}

		// Before 6 h from attempt 1: no retry.
		clk.set(baseTime.Add(5*time.Hour + 59*time.Minute))
		if d2.checkAutoUpdate(context.Background()) {
			t.Fatal("retried before 6 hours after failed restart")
		}

		// At 6 h from attempt 1: retries as attempt 2.
		clk.set(baseTime.Add(6 * time.Hour))
		if !d2.checkAutoUpdate(context.Background()) {
			t.Fatal("expected attempt 2 at 6 hours after failed restart")
		}
		if up2.callCount() != 1 {
			t.Fatalf("daemon 2 calls = %d, want 1", up2.callCount())
		}
		if st = readStateFileOnDisk(t, stateDir); st.Attempts != 2 || st.Installing != "1.2.0" {
			t.Fatalf("state after attempt 2 = %+v", st)
		}
	})
}

// Maintenance window coming before the request deadline installs in the window and counts the attempt.
func TestUpdateRequestWindowBeforeDeadline(t *testing.T) {
	startTime := time.Date(2026, 12, 24, 22, 0, 0, 0, time.Local)
	clk := newFakeClock(startTime)
	stateDir := t.TempDir()
	eng := &fakeEngine{
		enrolled:   true,
		statusJSON: statusWithRequest(t, "1.2.0", "02:00-04:00", "req-1", 24),
	}
	up := &fakeUpdater{runErr: errors.New("temporary error")}
	d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", up, clk)

	// 22:00: outside window and before tomorrow's 22:00 deadline.
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("ran outside window before deadline")
	}

	// 02:00 next morning: inside window, 20 hours before deadline.
	clk.set(time.Date(2026, 12, 25, 2, 0, 0, 0, time.Local))
	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("expected run in maintenance window before deadline")
	}
	if up.callCount() != 1 {
		t.Fatalf("calls = %d, want 1", up.callCount())
	}
	if st := readStateFileOnDisk(t, stateDir); st.Attempts != 1 || st.LastError != "temporary error" {
		t.Fatalf("state after window attempt = %+v", st)
	}

	// 03:00: still in window, but within 6 h retry wait.
	clk.set(time.Date(2026, 12, 25, 3, 0, 0, 0, time.Local))
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("retried within 6 hours in window")
	}

	// 10:00: 8 h later, outside window and before deadline.
	clk.set(time.Date(2026, 12, 25, 10, 0, 0, 0, time.Local))
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("ran outside window before deadline")
	}

	// 22:00: deadline reached, >= 6 h since window attempt -> attempt 2 runs.
	up.setErr(nil)
	clk.set(time.Date(2026, 12, 25, 22, 0, 0, 0, time.Local))
	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("expected attempt 2 at deadline")
	}
	if up.callCount() != 2 {
		t.Fatalf("calls = %d, want 2", up.callCount())
	}
	if st := readStateFileOnDisk(t, stateDir); st.Attempts != 2 || st.Installing != "1.2.0" {
		t.Fatalf("state after deadline attempt = %+v", st)
	}
}

// Moving the clock backward treats a future firstSeen as now so the deadline does not stretch.
func TestUpdateRequestClockMovedBack(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clk := newFakeClock(t0)
	stateDir := t.TempDir()
	eng := &fakeEngine{
		enrolled:   true,
		statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 4),
	}
	up := &fakeUpdater{}
	d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", up, clk)

	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("ran before deadline")
	}
	if resp := getUpdateResponse(t, d); resp.Request == nil || !resp.Request.InstallBy.Equal(t0.Add(4*time.Hour)) {
		t.Fatalf("initial installBy = %+v, want %v", resp.Request, t0.Add(4*time.Hour))
	}

	// Clock jumps back 3 hours to 09:00: firstSeen in the future counts as 09:00, so installBy is 13:00.
	movedBack := t0.Add(-3 * time.Hour)
	clk.set(movedBack)
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("ran right after clock moved back")
	}
	if resp := getUpdateResponse(t, d); resp.Request == nil || !resp.Request.InstallBy.Equal(movedBack.Add(4*time.Hour)) {
		t.Fatalf("clamped installBy = %+v, want %v", resp.Request, movedBack.Add(4*time.Hour))
	}

	clk.set(movedBack.Add(3*time.Hour + 59*time.Minute))
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("ran 1 minute before clamped deadline")
	}

	clk.set(movedBack.Add(4 * time.Hour))
	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("did not run at clamped deadline")
	}
	if up.callCount() != 1 {
		t.Fatalf("calls = %d, want 1", up.callCount())
	}
}

// postponeHours is clamped to 0..24: 0 and -5 install at once, 1000 waits 24 hours.
func TestUpdateRequestPostponeHoursClamping(t *testing.T) {
	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name          string
		postponeHours int
		wantWait      time.Duration
	}{
		{name: "zero", postponeHours: 0, wantWait: 0},
		{name: "negative clamped to zero", postponeHours: -5, wantWait: 0},
		{name: "over 24 clamped to 24", postponeHours: 1000, wantWait: 24 * time.Hour},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clk := newFakeClock(baseTime)
			stateDir := t.TempDir()
			eng := &fakeEngine{
				enrolled:   true,
				statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", tc.postponeHours),
			}
			up := &fakeUpdater{}
			d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", up, clk)

			// Check GET /v1/update first to verify the computed deadline.
			resp := getUpdateResponse(t, d)
			wantDeadline := baseTime.Add(tc.wantWait)
			if resp.Request == nil || !resp.Request.InstallBy.Equal(wantDeadline) {
				t.Fatalf("installBy = %+v, want %v", resp.Request, wantDeadline)
			}

			if tc.wantWait == 0 {
				if !d.checkAutoUpdate(context.Background()) {
					t.Fatal("expected immediate install")
				}
				if up.callCount() != 1 {
					t.Fatalf("calls = %d, want 1", up.callCount())
				}
				return
			}

			if d.checkAutoUpdate(context.Background()) {
				t.Fatal("installed before 24 h clamped deadline")
			}
			clk.set(baseTime.Add(tc.wantWait - time.Minute))
			if d.checkAutoUpdate(context.Background()) {
				t.Fatal("installed 1 minute before 24 h clamped deadline")
			}
			clk.set(wantDeadline)
			if !d.checkAutoUpdate(context.Background()) {
				t.Fatal("did not install at 24 h clamped deadline")
			}
			if up.callCount() != 1 {
				t.Fatalf("calls = %d, want 1", up.callCount())
			}
		})
	}
}

// Daemon shutdown during download clears Installing, does not count the attempt, and does not report failed.
func TestUpdateRequestShutdownDuringDownload(t *testing.T) {
	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	stateDir := t.TempDir()
	eng := &fakeEngine{
		enrolled:   true,
		statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 0),
	}
	up := &fakeUpdater{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", up, clk)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool, 1)
	go func() {
		done <- d.checkAutoUpdate(ctx)
	}()

	select {
	case <-up.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for download to start")
	}

	// State file must already record Installing before the installer starts.
	inFlight := readStateFileOnDisk(t, stateDir)
	if inFlight.Installing != "1.2.0" || inFlight.Attempts != 1 {
		t.Fatalf("state during download = %+v, want installing=1.2.0 attempts=1", inFlight)
	}

	// Cancel context to simulate daemon shutdown during download.
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cancelled checkAutoUpdate to finish")
	}

	after := readStateFileOnDisk(t, stateDir)
	if after.Installing != "" || after.Attempts != 0 || !after.LastAttempt.IsZero() || after.LastError != "" {
		t.Fatalf("state after shutdown cancel = %+v, want installing cleared and attempt uncounted", after)
	}
	if after.RequestID != "req-1" || !after.FirstSeen.Equal(baseTime) {
		t.Fatalf("request metadata lost after cancel: %+v", after)
	}
	for _, rep := range decodeUpdateReports(t, eng) {
		if rep.Phase == api.UpdatePhaseFailed {
			t.Fatalf("unexpected failed report on shutdown cancel: %+v", rep)
		}
	}

	// A new attempt starts immediately with no 6 h penalty once the daemon runs again.
	up.mu.Lock()
	up.started = nil
	up.release = nil
	up.mu.Unlock()
	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("expected retry immediately after shutdown cancel")
	}
	if st := readStateFileOnDisk(t, stateDir); st.Attempts != 1 || st.Installing != "1.2.0" {
		t.Fatalf("state after next run = %+v, want attempts=1 installing=1.2.0", st)
	}
}

// A detached installer still running after 15 minutes in the same process counts as failed.
func TestUpdateRequestInstallerStuck15Minutes(t *testing.T) {
	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	stateDir := t.TempDir()
	eng := &fakeEngine{
		enrolled:   true,
		statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 0),
	}
	up := &fakeUpdater{}
	d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", up, clk)

	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("attempt 1 did not start")
	}

	// 14 m 59 s later: still installing, another install gets 409.
	clk.advance(14*time.Minute + 59*time.Second)
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("started a second run while installer was still within 15 minutes")
	}
	if w := postUpdateInstall(d); w.Code != http.StatusConflict {
		t.Fatalf("install during 15m window status = %d, want 409", w.Code)
	}
	if st := readStateFileOnDisk(t, stateDir); st.Installing != "1.2.0" {
		t.Fatalf("installing cleared too early: %+v", st)
	}

	// At 15 m: installer counts as failed, Installing is cleared, failed is reported.
	clk.advance(1 * time.Second)
	if d.checkAutoUpdate(context.Background()) {
		t.Fatal("immediately retried before 6 h wait after 15 m timeout")
	}
	st := readStateFileOnDisk(t, stateDir)
	if st.Installing != "" || st.LastError != errInstallerDidNotFinish || st.Attempts != 1 {
		t.Fatalf("state after 15 m timeout = %+v", st)
	}

	resp := getUpdateResponse(t, d)
	if resp.State.Phase != selfupdate.PhaseFailed || resp.State.Error != errInstallerDidNotFinish {
		t.Fatalf("GET /v1/update state = %+v, want failed with %q", resp.State, errInstallerDidNotFinish)
	}
	if resp.Request == nil || resp.Request.Attempts != 1 || resp.Request.Failed {
		t.Fatalf("GET /v1/update request = %+v, want attempts=1 failed=false", resp.Request)
	}

	reports := decodeUpdateReports(t, eng)
	last := reports[len(reports)-1]
	if last.Phase != api.UpdatePhaseFailed || last.Error != errInstallerDidNotFinish || last.RequestID != "req-1" {
		t.Fatalf("last report = %+v, want failed timeout", last)
	}

	// At 6 h from attempt 1: attempt 2 starts cleanly.
	clk.set(baseTime.Add(6 * time.Hour))
	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("expected attempt 2 at 6 hours after stuck installer")
	}
	if up.callCount() != 2 {
		t.Fatalf("calls = %d, want 2", up.callCount())
	}
}

// Automatic starts skip when the state file cannot be written and retry once it can;
// user "Update now" starts anyway.
func TestUpdateRequestStateFileUnwritable(t *testing.T) {
	t.Run("automatic skips then retries when writable", func(t *testing.T) {
		baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		clk := newFakeClock(baseTime)
		stateDir := t.TempDir()
		blocker := filepath.Join(stateDir, updateRequestFileName)
		// A directory at the target file path makes os.Rename fail even when running as root.
		if err := os.Mkdir(blocker, 0o700); err != nil {
			t.Fatalf("mkdir blocker: %v", err)
		}

		eng := &fakeEngine{
			enrolled:   true,
			statusJSON: statusWithRequest(t, "1.2.0", "00:00-23:59", "req-1", 0),
		}
		up := &fakeUpdater{}
		d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", up, clk)

		if d.checkAutoUpdate(context.Background()) {
			t.Fatal("automatic deadline update started despite unwritable state file")
		}
		if up.callCount() != 0 {
			t.Fatalf("calls = %d, want 0", up.callCount())
		}

		// Also verify window-only trigger does not start when state cannot be written.
		eng.setStatus(statusWithUpdate(t, "1.2.0", "00:00-23:59"))
		if d.checkAutoUpdate(context.Background()) {
			t.Fatal("automatic window update started despite unwritable state file")
		}
		if up.callCount() != 0 {
			t.Fatalf("calls = %d, want 0", up.callCount())
		}

		// No temporary files should be left behind.
		entries, err := os.ReadDir(stateDir)
		if err != nil {
			t.Fatalf("readdir: %v", err)
		}
		for _, e := range entries {
			if strings.Contains(e.Name(), ".tmp") {
				t.Fatalf("leftover temp file: %s", e.Name())
			}
		}

		// Once the state file can be written, the next check succeeds.
		if err := os.Remove(blocker); err != nil {
			t.Fatalf("remove blocker: %v", err)
		}
		eng.setStatus(statusWithRequest(t, "1.2.0", "", "req-1", 0))
		if !d.checkAutoUpdate(context.Background()) {
			t.Fatal("expected automatic update to succeed once state file is writable")
		}
		if up.callCount() != 1 {
			t.Fatalf("calls = %d, want 1", up.callCount())
		}
		if st := readStateFileOnDisk(t, stateDir); st.Installing != "1.2.0" || st.Attempts != 1 {
			t.Fatalf("state after retry = %+v", st)
		}
	})

	t.Run("user update now starts anyway", func(t *testing.T) {
		baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		clk := newFakeClock(baseTime)
		stateDir := t.TempDir()
		blocker := filepath.Join(stateDir, updateRequestFileName)
		if err := os.Mkdir(blocker, 0o700); err != nil {
			t.Fatalf("mkdir blocker: %v", err)
		}

		eng := &fakeEngine{
			enrolled:   true,
			statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 24),
		}
		up := &fakeUpdater{}
		d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", up, clk)

		w := postUpdateInstall(d)
		if w.Code != http.StatusAccepted {
			t.Fatalf("user install status = %d, want 202: %s", w.Code, w.Body.String())
		}
		waitUntil(t, 2*time.Second, "user install with unwritable state", func() bool {
			return !isDaemonUpdateRunning(d)
		})
		if up.callCount() != 1 {
			t.Fatalf("calls = %d, want 1", up.callCount())
		}
	})
}

// With Updater nil: report idle with canInstall false once at start, never start anything,
// and still show the request in GET /v1/update. Dev builds also report canInstall false.
func TestUpdateRequestNilUpdaterAndDevBuild(t *testing.T) {
	t.Run("nil updater", func(t *testing.T) {
		baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		clk := newFakeClock(baseTime)
		stateDir := t.TempDir()
		eng := &fakeEngine{
			enrolled:   true,
			statusJSON: statusWithRequest(t, "1.2.0", "00:00-23:59", "req-1", 24),
		}
		d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", nil, clk)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		ctx, cancel := context.WithCancel(context.Background())
		serveErr := make(chan error, 1)
		go func() {
			serveErr <- d.Serve(ctx, ln)
		}()

		waitUntil(t, 2*time.Second, "idle report at start of Serve", func() bool {
			return len(eng.reportedUpdates()) >= 1
		})

		// GET /v1/update still exposes the open request and deadline.
		resp := getUpdateResponse(t, d)
		if resp.Available == nil || resp.Available.Version != "1.2.0" {
			t.Fatalf("available = %+v, want 1.2.0", resp.Available)
		}
		if resp.State.Phase != phaseUnsupported {
			t.Fatalf("state.phase = %q, want %q", resp.State.Phase, phaseUnsupported)
		}
		if resp.Request == nil || resp.Request.ID != "req-1" || !resp.Request.InstallBy.Equal(baseTime.Add(24*time.Hour)) {
			t.Fatalf("request = %+v, want req-1 with 24h deadline", resp.Request)
		}

		// Even past the deadline, checkAutoUpdate never starts anything or sends another report.
		clk.advance(48 * time.Hour)
		if d.checkAutoUpdate(ctx) {
			t.Fatal("nil updater started an update")
		}

		cancel()
		if err := <-serveErr; err != nil {
			t.Fatalf("Serve error: %v", err)
		}

		reports := decodeUpdateReports(t, eng)
		if len(reports) != 1 {
			t.Fatalf("reports = %+v, want exactly 1 idle report", reports)
		}
		if reports[0].Phase != api.UpdatePhaseIdle || reports[0].CanInstall || !reports[0].InstallBy.IsZero() {
			t.Fatalf("report[0] = %+v, want idle with canInstall=false", reports[0])
		}
	})

	t.Run("dev build reports canInstall false", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
		eng := &fakeEngine{
			enrolled:   true,
			statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 0),
		}
		up := &fakeUpdater{}
		d := newUpdateRequestDaemon(t, t.TempDir(), eng, "dev", up, clk)

		if d.checkAutoUpdate(context.Background()) {
			t.Fatal("dev build started an update")
		}
		if up.callCount() != 0 {
			t.Fatalf("calls = %d, want 0", up.callCount())
		}
		reports := decodeUpdateReports(t, eng)
		if len(reports) != 1 || reports[0].Phase != api.UpdatePhaseIdle || reports[0].CanInstall {
			t.Fatalf("reports = %+v, want single idle report with canInstall=false", reports)
		}
	})
}

// Phase poller reports downloading, verifying, and installing as Updater.State changes,
// without sending identical consecutive reports.
func TestUpdateRequestPhaseReportingAndDeduplication(t *testing.T) {
	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	stateDir := t.TempDir()
	eng := &fakeEngine{
		enrolled:   true,
		statusJSON: statusWithRequest(t, "1.2.0", "", "req-1", 0),
	}
	up := &fakeUpdater{}
	up.onRun = func(_ context.Context, target api.ClientUpdate) error {
		if !waitCond(2*time.Second, func() bool {
			return lastReportedPhase(eng) == api.UpdatePhaseDownloading
		}) {
			return errors.New("timed out waiting for downloading report")
		}
		// Let several poll ticks fire while still downloading to confirm deduplication.
		time.Sleep(35 * time.Millisecond)
		up.setState(selfupdate.State{Phase: selfupdate.PhaseVerifying, Version: target.Version})
		if !waitCond(2*time.Second, func() bool {
			return lastReportedPhase(eng) == api.UpdatePhaseVerifying
		}) {
			return errors.New("timed out waiting for verifying report")
		}
		time.Sleep(35 * time.Millisecond)
		up.setState(selfupdate.State{Phase: selfupdate.PhaseInstalling, Version: target.Version})
		return nil
	}
	d := newUpdateRequestDaemon(t, stateDir, eng, "1.1.0", up, clk)
	d.updatePollInterval = 10 * time.Millisecond

	if !d.checkAutoUpdate(context.Background()) {
		t.Fatal("expected run to start")
	}

	reports := decodeUpdateReports(t, eng)
	wantPhases := []string{
		api.UpdatePhaseDownloading,
		api.UpdatePhaseVerifying,
		api.UpdatePhaseInstalling,
	}
	if len(reports) != len(wantPhases) {
		t.Fatalf("reports = %+v, want phases %v", reports, wantPhases)
	}
	for i, want := range wantPhases {
		r := reports[i]
		if r.Phase != want || r.RequestID != "req-1" || r.Version != "1.2.0" || !r.CanInstall || !r.InstallBy.IsZero() {
			t.Errorf("report[%d] = %+v, want phase=%q req-1 1.2.0 canInstall=true no installBy", i, r, want)
		}
	}
}
