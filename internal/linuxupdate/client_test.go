//go:build linux

package linuxupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/selfupdate"
	"github.com/yuky2020/opensase/pkg/api"
)

func waitForRequestFile(t *testing.T, path string) installRequest {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil && len(data) > 0 {
			var req installRequest
			if uerr := json.Unmarshal(data, &req); uerr == nil && req.ID != "" {
				return req
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for request file %s", path)
	return installRequest{}
}

func waitForClientPhase(t *testing.T, c *Client, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c.State().Phase == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for Client phase %q (got %q)", want, c.State().Phase)
}

func TestClientInitialStateAndConcurrentRun(t *testing.T) {
	dir := t.TempDir()
	c := &Client{
		RequestPath:   filepath.Join(dir, "install-request.json"),
		StatePath:     filepath.Join(dir, "state.json"),
		PollInterval:  5 * time.Millisecond,
		PickupTimeout: 2 * time.Second,
		Timeout:       5 * time.Second,
		Systemd:       func() bool { return true },
		Logger:        slog.New(slog.DiscardHandler),
	}

	if got := c.State().Phase; got != selfupdate.PhaseIdle {
		t.Fatalf("initial State().Phase = %q, want %q", got, selfupdate.PhaseIdle)
	}

	up := api.ClientUpdate{Version: "1.4.0", ReleaseURL: "https://example.com/v1.4.0/"}
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- c.Run(context.Background(), up)
	}()

	req := waitForRequestFile(t, c.RequestPath)
	if !isValidRequestID(req.ID) {
		t.Fatalf("request ID %q is not 32 lowercase hex chars", req.ID)
	}

	// Second concurrent Run must fail with ErrInProgress and keep first Run's state.
	if err := c.Run(context.Background(), up); !errors.Is(err, selfupdate.ErrInProgress) {
		t.Fatalf("concurrent Run error = %v, want selfupdate.ErrInProgress", err)
	}

	if err := writeState(c.StatePath, updateState{
		ID:      req.ID,
		Phase:   selfupdate.PhaseDone,
		Version: "1.4.0",
		At:      time.Now().UTC(),
	}); err != nil {
		t.Fatalf("writeState: %v", err)
	}

	if err := <-firstDone; err != nil {
		t.Fatalf("first Run failed: %v", err)
	}
	if got := c.State().Phase; got != selfupdate.PhaseDone {
		t.Errorf("final State().Phase = %q, want %q", got, selfupdate.PhaseDone)
	}
}

func TestClientOutcomes(t *testing.T) {
	up := api.ClientUpdate{Version: "1.4.0", ReleaseURL: "https://example.com/v1.4.0/"}

	t.Run("picked-up timeout", func(t *testing.T) {
		dir := t.TempDir()
		reqPath := filepath.Join(dir, "install-request.json")
		c := &Client{
			RequestPath:   reqPath,
			StatePath:     filepath.Join(dir, "state.json"),
			PollInterval:  5 * time.Millisecond,
			PickupTimeout: 30 * time.Millisecond,
			Timeout:       time.Second,
			Systemd:       func() bool { return true },
			Logger:        slog.New(slog.DiscardHandler),
		}

		err := c.Run(context.Background(), up)
		if err == nil || err.Error() != "the update service did not start" {
			t.Fatalf("Run error = %v, want %q", err, "the update service did not start")
		}
		if _, statErr := os.Stat(reqPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("request file was not removed on pickup timeout: %v", statErr)
		}
		if got := c.State().Phase; got != selfupdate.PhaseFailed {
			t.Errorf("State().Phase = %q, want %q", got, selfupdate.PhaseFailed)
		}
	})

	t.Run("failed state", func(t *testing.T) {
		dir := t.TempDir()
		c := &Client{
			RequestPath:   filepath.Join(dir, "install-request.json"),
			StatePath:     filepath.Join(dir, "state.json"),
			PollInterval:  5 * time.Millisecond,
			PickupTimeout: 2 * time.Second,
			Timeout:       5 * time.Second,
			Systemd:       func() bool { return true },
			Logger:        slog.New(slog.DiscardHandler),
		}

		done := make(chan error, 1)
		go func() {
			done <- c.Run(context.Background(), up)
		}()

		req := waitForRequestFile(t, c.RequestPath)
		if err := writeState(c.StatePath, updateState{
			ID:      req.ID,
			Phase:   selfupdate.PhaseFailed,
			Version: "1.4.0",
			Error:   "apt-get failed: disk full",
			At:      time.Now().UTC(),
		}); err != nil {
			t.Fatalf("writeState: %v", err)
		}

		err := <-done
		if err == nil || err.Error() != "apt-get failed: disk full" {
			t.Fatalf("Run error = %v, want %q", err, "apt-get failed: disk full")
		}
		st := c.State()
		if st.Phase != selfupdate.PhaseFailed || st.Error != "apt-get failed: disk full" {
			t.Errorf("State() = %+v, want failed with apt-get error", st)
		}
	})

	t.Run("done state", func(t *testing.T) {
		dir := t.TempDir()
		c := &Client{
			RequestPath:   filepath.Join(dir, "install-request.json"),
			StatePath:     filepath.Join(dir, "state.json"),
			PollInterval:  5 * time.Millisecond,
			PickupTimeout: 2 * time.Second,
			Timeout:       5 * time.Second,
			Systemd:       func() bool { return true },
			Logger:        slog.New(slog.DiscardHandler),
		}

		done := make(chan error, 1)
		go func() {
			done <- c.Run(context.Background(), up)
		}()

		req := waitForRequestFile(t, c.RequestPath)
		for _, phase := range []string{selfupdate.PhaseVerifying, selfupdate.PhaseInstalling} {
			if err := writeState(c.StatePath, updateState{
				ID:      req.ID,
				Phase:   phase,
				Version: "1.4.0",
				At:      time.Now().UTC(),
			}); err != nil {
				t.Fatalf("writeState(%s): %v", phase, err)
			}
			waitForClientPhase(t, c, phase)
		}
		if err := writeState(c.StatePath, updateState{
			ID:      req.ID,
			Phase:   selfupdate.PhaseDone,
			Version: "1.4.0",
			At:      time.Now().UTC(),
		}); err != nil {
			t.Fatalf("writeState(done): %v", err)
		}

		if err := <-done; err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if got := c.State().Phase; got != selfupdate.PhaseDone {
			t.Errorf("State().Phase = %q, want %q", got, selfupdate.PhaseDone)
		}
	})

	t.Run("cancelled while downloading removes request and returns error", func(t *testing.T) {
		dir := t.TempDir()
		reqPath := filepath.Join(dir, "install-request.json")
		c := &Client{
			RequestPath:   reqPath,
			StatePath:     filepath.Join(dir, "state.json"),
			PollInterval:  5 * time.Millisecond,
			PickupTimeout: 2 * time.Second,
			Timeout:       5 * time.Second,
			Systemd:       func() bool { return true },
			Logger:        slog.New(slog.DiscardHandler),
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- c.Run(ctx, up)
		}()

		req := waitForRequestFile(t, reqPath)
		if err := writeState(c.StatePath, updateState{
			ID:      req.ID,
			Phase:   selfupdate.PhaseDownloading,
			Version: "1.4.0",
			At:      time.Now().UTC(),
		}); err != nil {
			t.Fatalf("writeState: %v", err)
		}
		cancel()

		err := <-done
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run error = %v, want context.Canceled", err)
		}
		if _, statErr := os.Stat(reqPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("request file was not removed on cancel while downloading: %v", statErr)
		}
	})

	t.Run("cancelled while installing returns nil", func(t *testing.T) {
		dir := t.TempDir()
		c := &Client{
			RequestPath:   filepath.Join(dir, "install-request.json"),
			StatePath:     filepath.Join(dir, "state.json"),
			PollInterval:  5 * time.Millisecond,
			PickupTimeout: 2 * time.Second,
			Timeout:       5 * time.Second,
			Systemd:       func() bool { return true },
			Logger:        slog.New(slog.DiscardHandler),
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- c.Run(ctx, up)
		}()

		req := waitForRequestFile(t, c.RequestPath)
		if err := writeState(c.StatePath, updateState{
			ID:      req.ID,
			Phase:   selfupdate.PhaseInstalling,
			Version: "1.4.0",
			At:      time.Now().UTC(),
		}); err != nil {
			t.Fatalf("writeState: %v", err)
		}
		waitForClientPhase(t, c, selfupdate.PhaseInstalling)
		cancel()

		if err := <-done; err != nil {
			t.Fatalf("Run error when cancelled while installing = %v, want nil", err)
		}
		if got := c.State().Phase; got != selfupdate.PhaseInstalling {
			t.Errorf("State().Phase = %q, want %q", got, selfupdate.PhaseInstalling)
		}
	})

	t.Run("foreign ID in state file is ignored", func(t *testing.T) {
		foreignID := "ffffffffffffffffffffffffffffffff"

		// Foreign "done" state must not falsely complete the run.
		dir1 := t.TempDir()
		statePath1 := filepath.Join(dir1, "state.json")
		if err := writeState(statePath1, updateState{
			ID:      foreignID,
			Phase:   selfupdate.PhaseDone,
			Version: "1.4.0",
			At:      time.Now().UTC(),
		}); err != nil {
			t.Fatalf("write foreign done state: %v", err)
		}
		c1 := &Client{
			RequestPath:   filepath.Join(dir1, "install-request.json"),
			StatePath:     statePath1,
			PollInterval:  5 * time.Millisecond,
			PickupTimeout: 40 * time.Millisecond,
			Timeout:       time.Second,
			Systemd:       func() bool { return true },
			Logger:        slog.New(slog.DiscardHandler),
		}
		err := c1.Run(context.Background(), up)
		if err == nil || err.Error() != "the update service did not start" {
			t.Fatalf("Run with foreign done state = %v, want pickup timeout", err)
		}

		// Foreign "failed" state must be ignored until own ID finishes.
		dir2 := t.TempDir()
		statePath2 := filepath.Join(dir2, "state.json")
		if err := writeState(statePath2, updateState{
			ID:      foreignID,
			Phase:   selfupdate.PhaseFailed,
			Version: "1.3.9",
			Error:   "old failure from another run",
			At:      time.Now().UTC(),
		}); err != nil {
			t.Fatalf("write foreign failed state: %v", err)
		}
		c2 := &Client{
			RequestPath:   filepath.Join(dir2, "install-request.json"),
			StatePath:     statePath2,
			PollInterval:  5 * time.Millisecond,
			PickupTimeout: 2 * time.Second,
			Timeout:       5 * time.Second,
			Systemd:       func() bool { return true },
			Logger:        slog.New(slog.DiscardHandler),
		}
		done := make(chan error, 1)
		go func() {
			done <- c2.Run(context.Background(), up)
		}()
		req := waitForRequestFile(t, c2.RequestPath)
		time.Sleep(20 * time.Millisecond)
		if err := writeState(statePath2, updateState{
			ID:      req.ID,
			Phase:   selfupdate.PhaseDone,
			Version: "1.4.0",
			At:      time.Now().UTC(),
		}); err != nil {
			t.Fatalf("write own done state: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("Run with foreign failed state then own done = %v, want nil", err)
		}
	})

	t.Run("overall timeout after pickup", func(t *testing.T) {
		dir := t.TempDir()
		c := &Client{
			RequestPath:   filepath.Join(dir, "install-request.json"),
			StatePath:     filepath.Join(dir, "state.json"),
			PollInterval:  5 * time.Millisecond,
			PickupTimeout: 2 * time.Second,
			Timeout:       60 * time.Millisecond,
			Systemd:       func() bool { return true },
			Logger:        slog.New(slog.DiscardHandler),
		}

		done := make(chan error, 1)
		go func() {
			done <- c.Run(context.Background(), up)
		}()

		req := waitForRequestFile(t, c.RequestPath)
		if err := writeState(c.StatePath, updateState{
			ID:      req.ID,
			Phase:   selfupdate.PhaseDownloading,
			Version: "1.4.0",
			At:      time.Now().UTC(),
		}); err != nil {
			t.Fatalf("writeState: %v", err)
		}

		err := <-done
		if err == nil || err.Error() != "update timed out" {
			t.Fatalf("Run error = %v, want %q", err, "update timed out")
		}
	})

	t.Run("OpenRC invokes zap then start", func(t *testing.T) {
		dir := t.TempDir()
		type call struct {
			name string
			args []string
			env  []string
		}
		var (
			mu    sync.Mutex
			calls []call
		)
		c := &Client{
			RequestPath:   filepath.Join(dir, "install-request.json"),
			StatePath:     filepath.Join(dir, "state.json"),
			PollInterval:  5 * time.Millisecond,
			PickupTimeout: 2 * time.Second,
			Timeout:       5 * time.Second,
			Systemd:       func() bool { return false },
			Logger:        slog.New(slog.DiscardHandler),
		}
		c.RunCommand = func(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
			mu.Lock()
			calls = append(calls, call{
				name: name,
				args: append([]string(nil), args...),
				env:  append([]string(nil), env...),
			})
			mu.Unlock()
			if len(args) == 2 && args[1] == "start" {
				req := waitForRequestFile(t, c.RequestPath)
				if err := writeState(c.StatePath, updateState{
					ID:      req.ID,
					Phase:   selfupdate.PhaseDone,
					Version: "1.4.0",
					At:      time.Now().UTC(),
				}); err != nil {
					return nil, err
				}
			}
			return nil, nil
		}

		if err := c.Run(context.Background(), up); err != nil {
			t.Fatalf("OpenRC Run failed: %v", err)
		}
		if len(calls) != 2 {
			t.Fatalf("got %d rc-service calls, want 2: %+v", len(calls), calls)
		}
		if calls[0].name != defaultRCServicePath || !slices.Equal(calls[0].args, []string{"opensase-update", "zap"}) {
			t.Errorf("first call = %+v, want %s opensase-update zap", calls[0], defaultRCServicePath)
		}
		if calls[1].name != defaultRCServicePath || !slices.Equal(calls[1].args, []string{"opensase-update", "start"}) {
			t.Errorf("second call = %+v, want %s opensase-update start", calls[1], defaultRCServicePath)
		}
		for i, cl := range calls {
			if !slices.Equal(cl.env, fixedEnv()) {
				t.Errorf("call %d env = %v, want fixed env", i, cl.env)
			}
		}
	})
}

func TestClientAndApplyEndToEnd(t *testing.T) {
	f := newApplyFixture(t, FormatAPK)
	pkgName := AssetName(FormatAPK, "1.4.0")
	pkgBytes := []byte("fake-apk-payload")
	sumsBytes := fmt.Appendf(nil, "%s  %s\n", sha256HexBytes(pkgBytes), pkgName)
	bundleBytes := []byte(`{"stub":"sigstore"}`)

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
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	c := &Client{
		RequestPath:   f.requestPath,
		StatePath:     f.statePath,
		PollInterval:  5 * time.Millisecond,
		PickupTimeout: 2 * time.Second,
		Timeout:       5 * time.Second,
		Systemd:       func() bool { return true },
		Logger:        slog.New(slog.DiscardHandler),
	}

	clientDone := make(chan error, 1)
	go func() {
		clientDone <- c.Run(context.Background(), api.ClientUpdate{
			Version:    "1.4.0",
			ReleaseURL: srv.URL + "/",
		})
	}()

	_ = waitForRequestFile(t, f.requestPath)

	applyCfg := f.baseConfig(srv.Client(), func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
		if name == "apk" && len(args) > 0 && args[0] == "info" {
			return []byte("opensase\n"), nil
		}
		if name == "apk" && len(args) > 0 && args[0] == "add" {
			return []byte("OK\n"), nil
		}
		return nil, fmt.Errorf("unexpected command: %s %v", name, args)
	})
	applyCfg.Now = time.Now

	if err := Apply(context.Background(), applyCfg); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if err := <-clientDone; err != nil {
		t.Fatalf("Client.Run failed: %v", err)
	}
	if got := c.State().Phase; got != selfupdate.PhaseDone {
		t.Errorf("Client final phase = %q, want %q", got, selfupdate.PhaseDone)
	}
}
