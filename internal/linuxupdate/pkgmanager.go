//go:build linux

package linuxupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxCommandOutput     = 64 * 1024 // 64 KiB
	expectedPackageOwner = "opensase"
)

// CommandRunner runs an external command without a shell and returns its combined output.
type CommandRunner func(ctx context.Context, env []string, name string, args ...string) (output []byte, err error)

type pkgManagerConfig struct {
	run            CommandRunner
	lookPath       func(name string) (string, error)
	pacmanLockPath string
	pacmanLockPoll time.Duration
	pacmanLockWait time.Duration
	now            func() time.Time
}

func fixedEnv() []string {
	return []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root",
		"LC_ALL=C",
		"DEBIAN_FRONTEND=noninteractive",
		"NEEDRESTART_SUSPEND=1",
		"ZYPP_LOCK_TIMEOUT=300",
	}
}

func systemToolDirs() []string {
	return []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"}
}

func lookupSystemTool(name string) (string, error) {
	return lookupToolInDirs(name, systemToolDirs())
}

func lookupToolInDirs(name string, dirs []string) (string, error) {
	if name == "" {
		return "", errors.New("empty command name")
	}
	if filepath.IsAbs(name) {
		if isExecutableFile(name) {
			return name, nil
		}
		return "", fmt.Errorf("%s: %w", name, os.ErrNotExist)
	}
	if strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("invalid command name %q", name)
	}
	for _, dir := range dirs {
		cand := filepath.Join(dir, name)
		if isExecutableFile(cand) {
			return cand, nil
		}
	}
	return "", fmt.Errorf("%s not found in system directories: %w", name, exec.ErrNotFound)
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func defaultCommandRunner(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	return runInDirs(ctx, systemToolDirs(), env, name, args...)
}

func runInDirs(ctx context.Context, dirs, env []string, name string, args ...string) ([]byte, error) {
	binPath, err := lookupToolInDirs(name, dirs)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, binPath, args...) //nolint:gosec // G204: binary resolved in fixed system directories without a shell
	if len(env) == 0 {
		cmd.Env = fixedEnv()
	} else {
		cmd.Env = append([]string(nil), env...)
	}
	out := newTailBuffer(maxCommandOutput)
	cmd.Stdout = out
	cmd.Stderr = out
	err = cmd.Run()
	return out.Bytes(), err
}

// tailBuffer keeps only the last limit bytes written to it.
type tailBuffer struct {
	mu    sync.Mutex
	limit int
	buf   []byte
	pos   int
	full  bool
}

func newTailBuffer(limit int) *tailBuffer {
	return &tailBuffer{limit: limit}
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	n := len(p)
	if b.limit <= 0 || n == 0 {
		return n, nil
	}
	if n >= b.limit {
		if len(b.buf) != b.limit {
			b.buf = make([]byte, b.limit)
		}
		copy(b.buf, p[n-b.limit:])
		b.pos = 0
		b.full = true
		return n, nil
	}
	if !b.full {
		if len(b.buf)+n <= b.limit {
			b.buf = append(b.buf, p...)
			if len(b.buf) == b.limit {
				b.pos = 0
				b.full = true
			}
			return n, nil
		}
		full := make([]byte, b.limit)
		existing := len(b.buf)
		copy(full, b.buf)
		first := b.limit - existing
		copy(full[existing:], p[:first])
		rem := p[first:]
		copy(full, rem)
		b.buf = full
		b.pos = len(rem)
		b.full = true
		return n, nil
	}

	first := b.limit - b.pos
	if n <= first {
		copy(b.buf[b.pos:], p)
		b.pos += n
		if b.pos == b.limit {
			b.pos = 0
		}
		return n, nil
	}
	copy(b.buf[b.pos:], p[:first])
	rem := p[first:]
	copy(b.buf, rem)
	b.pos = len(rem)
	return n, nil
}

func (b *tailBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.full {
		out := make([]byte, len(b.buf))
		copy(out, b.buf)
		return out
	}
	out := make([]byte, b.limit)
	n := copy(out, b.buf[b.pos:])
	copy(out[n:], b.buf[:b.pos])
	return out
}

// checkOwner verifies that the host's package manager reports binaryPath as owned by opensase.
func checkOwner(ctx context.Context, cfg pkgManagerConfig, format Format, binaryPath string) error {
	var (
		tool string
		args []string
	)
	switch format {
	case FormatDeb:
		tool = "dpkg-query"
		args = []string{"-S", binaryPath}
	case FormatRPM:
		tool = "rpm"
		args = []string{"-qf", "--qf", "%{NAME}", binaryPath}
	case FormatArch:
		tool = "pacman"
		args = []string{"-Qqo", binaryPath}
	case FormatAPK:
		tool = "apk"
		args = []string{"info", "-qW", binaryPath}
	default:
		return fmt.Errorf("unsupported package format %q", format)
	}

	out, err := cfg.run(ctx, fixedEnv(), tool, args...)
	if err != nil {
		return formatCommandError(tool, out, err)
	}

	var owner string
	var ok bool
	if format == FormatDeb {
		owner, ok = parseDebOwner(out, binaryPath)
	} else {
		lines := nonEmptyLines(out)
		if len(lines) == 1 {
			owner = lines[0]
			ok = true
		}
	}
	if !ok || owner != expectedPackageOwner {
		return fmt.Errorf("%s is not owned by the %s package", binaryPath, expectedPackageOwner)
	}
	return nil
}

// parseDebOwner parses "opensase: /usr/bin/opensased" (or "opensase:amd64: /usr/bin/opensased").
func parseDebOwner(out []byte, binaryPath string) (string, bool) {
	lines := nonEmptyLines(out)
	if len(lines) != 1 {
		return "", false
	}
	pkgPart, pathPart, ok := strings.Cut(lines[0], ": ")
	if !ok || strings.TrimSpace(pathPart) != binaryPath {
		return "", false
	}
	pkgPart = strings.TrimSpace(pkgPart)
	pkgPart = strings.TrimSuffix(pkgPart, ":amd64")
	return pkgPart, pkgPart != ""
}

// installPackage runs the host's package manager to install pkgPath.
// Once the install command starts, it runs under context.WithoutCancel so a
// signal or cancelled context never leaves a broken package database.
func installPackage(ctx context.Context, cfg pkgManagerConfig, format Format, pkgPath string) error {
	var (
		tool string
		args []string
	)
	switch format {
	case FormatDeb:
		tool = "apt-get"
		args = []string{
			"-y",
			"-o", "DPkg::Lock::Timeout=300",
			"-o", "Dpkg::Options::=--force-confdef",
			"-o", "Dpkg::Options::=--force-confold",
			"install",
			pkgPath,
		}
	case FormatRPM:
		if _, err := cfg.lookPath("dnf"); err == nil {
			tool = "dnf"
			args = []string{"install", "-y", pkgPath}
		} else if _, err := cfg.lookPath("zypper"); err == nil {
			tool = "zypper"
			args = []string{"-n", "install", "--allow-unsigned-rpm", pkgPath}
		} else {
			return errors.New("neither dnf nor zypper found")
		}
	case FormatArch:
		if err := waitForPacmanLock(ctx, cfg.pacmanLockPath, cfg.pacmanLockPoll, cfg.pacmanLockWait, cfg.now); err != nil {
			return err
		}
		tool = "pacman"
		args = []string{"-U", "--noconfirm", pkgPath}
	case FormatAPK:
		tool = "apk"
		args = []string{"add", "--wait", "300", "--no-network", "--allow-untrusted", pkgPath}
	default:
		return fmt.Errorf("unsupported package format %q", format)
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	out, err := cfg.run(context.WithoutCancel(ctx), fixedEnv(), tool, args...)
	if err != nil {
		return formatCommandError(tool, out, err)
	}
	return nil
}

func waitForPacmanLock(ctx context.Context, lockPath string, poll, timeout time.Duration, now func() time.Time) error {
	deadline := now().Add(timeout)
	for {
		_, err := os.Lstat(lockPath)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if !now().Before(deadline) {
			return errors.New("pacman is busy")
		}
		wait := poll
		if rem := deadline.Sub(now()); rem < wait {
			wait = rem
		}
		if wait <= 0 {
			return errors.New("pacman is busy")
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func formatCommandError(tool string, out []byte, err error) error {
	if line := lastNonEmptyLine(out); line != "" {
		return fmt.Errorf("%s failed: %s", tool, line)
	}
	return fmt.Errorf("%s failed: %w", tool, err)
}

func lastNonEmptyLine(out []byte) string {
	lines := strings.Split(string(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line != "" {
			return line
		}
	}
	return ""
}

func nonEmptyLines(out []byte) []string {
	var res []string
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(raw)
		if line != "" {
			res = append(res, line)
		}
	}
	return res
}
