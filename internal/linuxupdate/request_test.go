//go:build linux

package linuxupdate

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/yuky2020/opensase/internal/selfupdate"
)

const testReqID = "0123456789abcdef0123456789abcdef"

func TestReadAndRemoveRequest(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	log := slog.New(slog.DiscardHandler)

	mustJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return b
	}

	tests := []struct {
		name      string
		setup     func(t *testing.T, path string)
		wantReq   bool
		wantErr   bool
		wantGone  bool
		keepChild string // relative file inside non-empty directory that must survive
	}{
		{
			name:     "missing",
			setup:    func(*testing.T, string) {},
			wantReq:  false,
			wantGone: true,
		},
		{
			name: "symlink to regular file",
			setup: func(t *testing.T, path string) {
				target := filepath.Join(filepath.Dir(path), "target.json")
				data := mustJSON(t, installRequest{
					ID:         testReqID,
					Version:    "1.4.0",
					ReleaseURL: "https://example.com/v1.4.0/",
					CreatedAt:  now,
				})
				if err := os.WriteFile(target, data, 0o600); err != nil {
					t.Fatalf("write target: %v", err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
			wantReq:  false,
			wantGone: true,
		},
		{
			name: "dangling symlink",
			setup: func(t *testing.T, path string) {
				if err := os.Symlink(filepath.Join(filepath.Dir(path), "does-not-exist"), path); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
			wantReq:  false,
			wantGone: true,
		},
		{
			name: "empty directory",
			setup: func(t *testing.T, path string) {
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
			},
			wantReq:  false,
			wantGone: true,
		},
		{
			name: "non-empty directory returns error and is not recursively deleted",
			setup: func(t *testing.T, path string) {
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				if err := os.WriteFile(filepath.Join(path, "keep"), []byte("data"), 0o600); err != nil {
					t.Fatalf("write child: %v", err)
				}
			},
			wantReq:   false,
			wantErr:   true,
			wantGone:  false,
			keepChild: "keep",
		},
		{
			name: "FIFO does not block",
			setup: func(t *testing.T, path string) {
				if err := unix.Mkfifo(path, 0o600); err != nil {
					t.Fatalf("mkfifo: %v", err)
				}
			},
			wantReq:  false,
			wantGone: true,
		},
		{
			name: "too large",
			setup: func(t *testing.T, path string) {
				data := strings.Repeat("a", maxRequestBytes+1)
				if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
			},
			wantReq:  false,
			wantGone: true,
		},
		{
			name: "empty file",
			setup: func(t *testing.T, path string) {
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
			},
			wantReq:  false,
			wantGone: true,
		},
		{
			name: "bad JSON",
			setup: func(t *testing.T, path string) {
				if err := os.WriteFile(path, []byte("{not-json"), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
			},
			wantReq:  false,
			wantGone: true,
		},
		{
			name: "invalid ID uppercase",
			setup: func(t *testing.T, path string) {
				data := mustJSON(t, installRequest{
					ID:         strings.ToUpper(testReqID),
					Version:    "1.4.0",
					ReleaseURL: "https://example.com/v1.4.0/",
					CreatedAt:  now,
				})
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
			},
			wantReq:  false,
			wantGone: true,
		},
		{
			name: "invalid ID short",
			setup: func(t *testing.T, path string) {
				data := mustJSON(t, installRequest{
					ID:         "0123456789abcdef",
					Version:    "1.4.0",
					ReleaseURL: "https://example.com/v1.4.0/",
					CreatedAt:  now,
				})
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
			},
			wantReq:  false,
			wantGone: true,
		},
		{
			name: "too old",
			setup: func(t *testing.T, path string) {
				data := mustJSON(t, installRequest{
					ID:         testReqID,
					Version:    "1.4.0",
					ReleaseURL: "https://example.com/v1.4.0/",
					CreatedAt:  now.Add(-15*time.Minute - time.Second),
				})
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
			},
			wantReq:  false,
			wantGone: true,
		},
		{
			name: "from the future",
			setup: func(t *testing.T, path string) {
				data := mustJSON(t, installRequest{
					ID:         testReqID,
					Version:    "1.4.0",
					ReleaseURL: "https://example.com/v1.4.0/",
					CreatedAt:  now.Add(1*time.Minute + time.Second),
				})
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
			},
			wantReq:  false,
			wantGone: true,
		},
		{
			name: "missing createdAt",
			setup: func(t *testing.T, path string) {
				data := mustJSON(t, installRequest{
					ID:         testReqID,
					Version:    "1.4.0",
					ReleaseURL: "https://example.com/v1.4.0/",
				})
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
			},
			wantReq:  false,
			wantGone: true,
		},
		{
			name: "valid request at 14m59s old",
			setup: func(t *testing.T, path string) {
				if err := writeRequest(path, installRequest{
					ID:         testReqID,
					Version:    "1.4.0",
					ReleaseURL: "https://example.com/v1.4.0/",
					CreatedAt:  now.Add(-14*time.Minute - 59*time.Second),
				}); err != nil {
					t.Fatalf("writeRequest: %v", err)
				}
			},
			wantReq:  true,
			wantGone: true,
		},
		{
			name: "valid request 30s ahead",
			setup: func(t *testing.T, path string) {
				if err := writeRequest(path, installRequest{
					ID:         testReqID,
					Version:    "1.4.0",
					ReleaseURL: "https://example.com/v1.4.0/",
					CreatedAt:  now.Add(30 * time.Second),
				}); err != nil {
					t.Fatalf("writeRequest: %v", err)
				}
			},
			wantReq:  true,
			wantGone: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "install-request.json")
			tc.setup(t, path)

			req, err := readAndRemoveRequest(path, now, log)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("readAndRemoveRequest succeeded, want error")
				}
			} else if err != nil {
				t.Fatalf("readAndRemoveRequest unexpected error: %v", err)
			}

			if tc.wantReq {
				if req == nil || req.ID != testReqID || req.Version != "1.4.0" {
					t.Fatalf("got req = %+v, want ID=%q Version=1.4.0", req, testReqID)
				}
			} else if req != nil {
				t.Fatalf("got req = %+v, want nil", req)
			}

			_, statErr := os.Lstat(path)
			if tc.wantGone && !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("request path still exists after readAndRemoveRequest (statErr=%v)", statErr)
			}
			if !tc.wantGone && statErr != nil {
				t.Errorf("expected path to remain, statErr=%v", statErr)
			}
			if tc.keepChild != "" {
				if _, err := os.Stat(filepath.Join(path, tc.keepChild)); err != nil {
					t.Errorf("child inside non-empty dir was removed: %v", err)
				}
			}
		})
	}
}

func TestWriteRequestPermissionsAndID(t *testing.T) {
	id, err := newRequestID()
	if err != nil {
		t.Fatalf("newRequestID: %v", err)
	}
	if !isValidRequestID(id) {
		t.Fatalf("newRequestID produced invalid ID %q", id)
	}

	path := filepath.Join(t.TempDir(), "sub", "install-request.json")
	if err := writeRequest(path, installRequest{
		ID:         id,
		Version:    "1.4.0",
		ReleaseURL: "https://example.com/v1.4.0/",
		CreatedAt:  time.Now().UTC(),
	}); err != nil {
		t.Fatalf("writeRequest: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("request file perm = %04o, want 0600", perm)
	}
}

func TestStateWriteAndRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	// Missing state file returns found=false, err=nil.
	if _, found, err := readState(path); err != nil || found {
		t.Fatalf("readState(missing) = found:%v err:%v, want false, nil", found, err)
	}

	at := time.Date(2026, 12, 24, 12, 30, 0, 0, time.UTC)
	want := updateState{
		ID:      testReqID,
		Phase:   selfupdate.PhaseVerifying,
		Version: "1.4.0",
		At:      at,
	}
	if err := writeState(path, want); err != nil {
		t.Fatalf("writeState: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Errorf("state file perm = %04o, want 0644", perm)
	}

	got, found, err := readState(path)
	if err != nil || !found {
		t.Fatalf("readState = found:%v err:%v", found, err)
	}
	if got.ID != want.ID || got.Phase != want.Phase || got.Version != want.Version || !got.At.Equal(want.At) {
		t.Errorf("readState = %+v, want %+v", got, want)
	}

	// Symlink is refused.
	linkPath := filepath.Join(dir, "state-link.json")
	if err := os.Symlink(path, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, _, err := readState(linkPath); err == nil {
		t.Error("readState followed symlink, want error")
	}

	// Oversized state file (> 4 KiB) is refused.
	bigPath := filepath.Join(dir, "state-big.json")
	if err := os.WriteFile(bigPath, []byte(strings.Repeat("x", maxStateBytes+1)), 0o644); err != nil {
		t.Fatalf("write big state: %v", err)
	}
	if _, _, err := readState(bigPath); err == nil {
		t.Error("readState accepted oversized file, want error")
	}

	// FIFO does not block and is refused.
	fifoPath := filepath.Join(dir, "state-fifo")
	if err := unix.Mkfifo(fifoPath, 0o644); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, _, err := readState(fifoPath); err == nil {
		t.Error("readState accepted FIFO, want error")
	}
}
