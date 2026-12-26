package clientnet

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"github.com/yuky2020/opensase/internal/wfp"
)

// The kill switch filters end with the process that installed them. During an update a copy of
// the daemon, outside the program folder that the installer replaces, installs them again and
// keeps them until the new version is connected (ADR-0065).

// UpdateHoldCommand is the daemon's argument that runs RunUpdateHold.
const UpdateHoldCommand = "hold-kill-switch"

const (
	holdExeName     = "opensased-hold.exe"
	holdReleaseName = "release" // the new version creates it to end the hold
	holdReady       = "ready"
	holdMaxLimit    = 2 * time.Minute
)

type updateHold struct {
	Options wfp.Options
	Limit   time.Duration
}

func holdForUpdatePlatform(ctx context.Context, dir string, _ Config, limit time.Duration, log *slog.Logger) error {
	opts, ok := wfp.Active()
	if !ok {
		return errors.New("the kill switch is not on")
	}
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate the service: %w", err)
	}
	opts.ServicePath = self // the new version is installed at the same path
	opts.AnyResolver = true // it must find the Control Plane before it has a tunnel
	in, err := json.Marshal(updateHold{Options: opts, Limit: limit})
	if err != nil {
		return err
	}

	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("clean the hold directory: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil { // inherits the state directory's protected ACL
		return fmt.Errorf("create the hold directory: %w", err)
	}
	exe := filepath.Join(dir, holdExeName)
	if err := copyFile(self, exe); err != nil {
		return fmt.Errorf("copy the service: %w", err)
	}

	// Breaking away from a job is not always permitted, and not needed outside of one.
	flags := uint32(windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS)
	err = startUpdateHold(ctx, exe, dir, in, flags|windows.CREATE_BREAKAWAY_FROM_JOB)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		err = startUpdateHold(ctx, exe, dir, in, flags)
	}
	if err != nil {
		return err
	}
	log.InfoContext(ctx, "kill switch stays on during the update", "limit", limit)
	return nil
}

// startUpdateHold returns once the other process has installed the filters.
func startUpdateHold(ctx context.Context, exe, dir string, in []byte, flags uint32) error {
	inR, inW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer func() { _ = inW.Close() }()
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		return err
	}
	defer func() { _ = outR.Close() }()

	// WithoutCancel: the process must outlive this one.
	cmd := exec.CommandContext(context.WithoutCancel(ctx), exe, UpdateHoldCommand) //nolint:gosec // G204: our own copy in a protected directory
	cmd.Dir = dir
	cmd.Stdin, cmd.Stdout = inR, outW
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags}
	err = cmd.Start()
	_, _ = inR.Close(), outW.Close()
	if err != nil {
		return fmt.Errorf("start the hold process: %w", err)
	}

	answer := make(chan string, 1)
	go func() {
		if _, err := inW.Write(append(in, '\n')); err != nil {
			answer <- err.Error()
			return
		}
		line, _ := bufio.NewReader(io.LimitReader(outR, 1024)).ReadString('\n')
		answer <- line
	}()
	select {
	case line := <-answer:
		if line == holdReady+"\n" {
			_ = cmd.Process.Release()
			return nil
		}
		err = fmt.Errorf("hold process: %q", line)
	case <-ctx.Done():
		err = ctx.Err()
	}
	_ = cmd.Process.Kill()
	_ = cmd.Process.Release()
	return err
}

// RunUpdateHold is the other process: it reads the filters from r, installs them, answers on w
// and keeps them until the new version releases them or the limit passes.
func RunUpdateHold(r io.Reader, w io.Writer) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	line, err := bufio.NewReader(io.LimitReader(r, 1<<20)).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("read the filters: %w", err)
	}
	var h updateHold
	if err := json.Unmarshal(line, &h); err != nil {
		return fmt.Errorf("read the filters: %w", err)
	}
	if h.Limit <= 0 || h.Limit > holdMaxLimit {
		h.Limit = holdMaxLimit
	}
	release, err := wfp.HoldForUpdate(h.Options)
	if err != nil {
		return fmt.Errorf("install the filters: %w", err)
	}
	defer release()
	if _, err := fmt.Fprintln(w, holdReady); err != nil {
		return err // the service gave up
	}

	marker := filepath.Join(filepath.Dir(exe), holdReleaseName)
	end := time.Now().Add(h.Limit)
	for time.Now().Before(end) {
		if _, err := os.Stat(marker); err == nil {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil
}

func releaseUpdateHoldPlatform(_ context.Context, dir string) error {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := os.WriteFile(filepath.Join(dir, holdReleaseName), nil, 0o600); err != nil {
		return err
	}
	// Windows cannot delete the program while it runs. What stays is removed by the next hold.
	go func() {
		for range 10 {
			time.Sleep(500 * time.Millisecond)
			if os.Remove(filepath.Join(dir, holdExeName)) == nil {
				_ = os.RemoveAll(dir)
				return
			}
		}
	}()
	return nil
}

func copyFile(src, dst string) (err error) {
	in, err := os.Open(src) //nolint:gosec // G304: our own executable
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700) //nolint:gosec // G304: a fixed name in a protected directory
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, out.Close()) }()
	_, err = io.Copy(out, in)
	return err
}
