//go:build linux

package linuxupdate

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	maxRequestBytes = 4 * 1024 // 4 KiB
	maxStateBytes   = 4 * 1024 // 4 KiB
	maxRequestAge   = 15 * time.Minute
	maxRequestSkew  = 1 * time.Minute
)

type installRequest struct {
	ID         string    `json:"id"`
	Version    string    `json:"version"`
	ReleaseURL string    `json:"releaseUrl"`
	CreatedAt  time.Time `json:"createdAt"`
}

type updateState struct {
	ID      string    `json:"id"`
	Phase   string    `json:"phase"`
	Version string    `json:"version,omitempty"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at,omitzero"`
}

func newRequestID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate request id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func isValidRequestID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// writeRequest writes req atomically to path with mode 0600.
func writeRequest(path string, req installRequest) error {
	data, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("marshal update request: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create request directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".install-request.json.tmp*")
	if err != nil {
		return fmt.Errorf("create temp update request: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod update request: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write update request: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync update request: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close update request: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename update request: %w", err)
	}
	return nil
}

// readAndRemoveRequest reads and validates the request file at path, always
// removing path with os.Remove. Missing or invalid requests return (nil, nil)
// so the updater exits cleanly without looping. A path that cannot be removed
// (such as a non-empty directory) logs and returns an error.
func readAndRemoveRequest(path string, now time.Time, log *slog.Logger) (*installRequest, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: request path comes from Config
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		log.Warn("ignoring unreadable update request", "path", path, "err", err)
		if rmErr := removeRequestPath(path, log); rmErr != nil {
			return nil, rmErr
		}
		return nil, nil
	}

	info, statErr := f.Stat()
	var data []byte
	var readErr error
	if statErr == nil && info.Mode().IsRegular() && info.Size() <= maxRequestBytes {
		data, readErr = io.ReadAll(io.LimitReader(f, maxRequestBytes+1))
	}
	_ = f.Close()

	if rmErr := removeRequestPath(path, log); rmErr != nil {
		return nil, rmErr
	}

	if statErr != nil {
		log.Warn("ignoring update request: stat failed", "path", path, "err", statErr)
		return nil, nil
	}
	if !info.Mode().IsRegular() {
		log.Warn("ignoring non-regular update request", "path", path, "mode", info.Mode().String())
		return nil, nil
	}
	if info.Size() > maxRequestBytes || len(data) > maxRequestBytes {
		log.Warn("ignoring oversized update request", "path", path)
		return nil, nil
	}
	if readErr != nil {
		log.Warn("ignoring unreadable update request", "path", path, "err", readErr)
		return nil, nil
	}
	if len(bytes.TrimSpace(data)) == 0 {
		log.Warn("ignoring empty update request", "path", path)
		return nil, nil
	}

	var req installRequest
	if err := json.Unmarshal(data, &req); err != nil {
		log.Warn("ignoring malformed update request", "path", path, "err", err)
		return nil, nil
	}
	if !isValidRequestID(req.ID) {
		log.Warn("ignoring update request with invalid id", "path", path)
		return nil, nil
	}
	if req.CreatedAt.IsZero() {
		log.Warn("ignoring update request without timestamp", "path", path, "id", req.ID)
		return nil, nil
	}
	if now.Sub(req.CreatedAt) > maxRequestAge {
		log.Warn("ignoring expired update request", "path", path, "id", req.ID)
		return nil, nil
	}
	if req.CreatedAt.Sub(now) > maxRequestSkew {
		log.Warn("ignoring future update request", "path", path, "id", req.ID)
		return nil, nil
	}
	return &req, nil
}

func removeRequestPath(path string, log *slog.Logger) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Error("cannot remove update request path", "path", path, "err", err)
		return fmt.Errorf("remove update request: %w", err)
	}
	return nil
}

// writeState writes st atomically to path with mode 0644 so opensased can read it.
func writeState(path string, st updateState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("marshal update state: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: state directory must allow opensased to traverse and read state.json
		return fmt.Errorf("create state directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".state.json.tmp*")
	if err != nil {
		return fmt.Errorf("create temp update state: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o644); err != nil { //nolint:gosec // G302: state.json must be world-readable so sandboxed opensased can read progress
		_ = tmp.Close()
		return fmt.Errorf("chmod update state: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write update state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync update state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close update state: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename update state: %w", err)
	}
	return nil
}

// readState reads the updater state file without following links and enforces a 4 KiB cap.
// When the file does not exist, it returns (zero, false, nil).
func readState(path string) (updateState, bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: state path comes from Client config
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return updateState{}, false, nil
		}
		return updateState{}, false, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return updateState{}, false, err
	}
	if !info.Mode().IsRegular() {
		return updateState{}, false, errors.New("state file is not a regular file")
	}
	if info.Size() > maxStateBytes {
		return updateState{}, false, errors.New("state file exceeds 4 KiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil {
		return updateState{}, false, err
	}
	if len(data) > maxStateBytes {
		return updateState{}, false, errors.New("state file exceeds 4 KiB")
	}
	var st updateState
	if err := json.Unmarshal(data, &st); err != nil {
		return updateState{}, false, err
	}
	return st, true, nil
}
