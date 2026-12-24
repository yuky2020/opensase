//go:build linux

package linuxupdate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOwnerCheckExactArgsAndValidation(t *testing.T) {
	tests := []struct {
		name     string
		format   Format
		output   string
		runErr   error
		wantTool string
		wantArgs []string
		wantErr  string
	}{
		{
			name:     "deb ok",
			format:   FormatDeb,
			output:   "opensase: /usr/bin/opensased\n",
			wantTool: "dpkg-query",
			wantArgs: []string{"-S", DefaultBinaryPath},
		},
		{
			name:     "deb multiarch ok",
			format:   FormatDeb,
			output:   "opensase:amd64: /usr/bin/opensased\n",
			wantTool: "dpkg-query",
			wantArgs: []string{"-S", DefaultBinaryPath},
		},
		{
			name:     "deb wrong owner",
			format:   FormatDeb,
			output:   "otherpkg: /usr/bin/opensased\n",
			wantTool: "dpkg-query",
			wantArgs: []string{"-S", DefaultBinaryPath},
			wantErr:  "not owned by the opensase package",
		},
		{
			name:     "rpm ok",
			format:   FormatRPM,
			output:   "opensase",
			wantTool: "rpm",
			wantArgs: []string{"-qf", "--qf", "%{NAME}", DefaultBinaryPath},
		},
		{
			name:     "rpm wrong owner",
			format:   FormatRPM,
			output:   "something-else\n",
			wantTool: "rpm",
			wantArgs: []string{"-qf", "--qf", "%{NAME}", DefaultBinaryPath},
			wantErr:  "not owned by the opensase package",
		},
		{
			name:     "arch ok",
			format:   FormatArch,
			output:   "opensase\n",
			wantTool: "pacman",
			wantArgs: []string{"-Qqo", DefaultBinaryPath},
		},
		{
			name:     "arch wrong owner",
			format:   FormatArch,
			output:   "custom-opensase\n",
			wantTool: "pacman",
			wantArgs: []string{"-Qqo", DefaultBinaryPath},
			wantErr:  "not owned by the opensase package",
		},
		{
			name:     "apk ok",
			format:   FormatAPK,
			output:   "opensase\n",
			wantTool: "apk",
			wantArgs: []string{"info", "-qW", DefaultBinaryPath},
		},
		{
			name:     "apk wrong owner",
			format:   FormatAPK,
			output:   "other\n",
			wantTool: "apk",
			wantArgs: []string{"info", "-qW", DefaultBinaryPath},
			wantErr:  "not owned by the opensase package",
		},
		{
			name:     "owner command missing",
			format:   FormatDeb,
			runErr:   exec.ErrNotFound,
			wantTool: "dpkg-query",
			wantArgs: []string{"-S", DefaultBinaryPath},
			wantErr:  "dpkg-query failed:",
		},
		{
			name:     "owner command failed with output",
			format:   FormatRPM,
			output:   "warning: noise\nfile /usr/bin/opensased is not owned by any package\n\n",
			runErr:   errors.New("exit status 1"),
			wantTool: "rpm",
			wantArgs: []string{"-qf", "--qf", "%{NAME}", DefaultBinaryPath},
			wantErr:  "rpm failed: file /usr/bin/opensased is not owned by any package",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotTool string
			var gotArgs []string
			var gotEnv []string

			cfg := pkgManagerConfig{
				run: func(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
					gotEnv = append([]string(nil), env...)
					gotTool = name
					gotArgs = append([]string(nil), args...)
					return []byte(tc.output), tc.runErr
				},
			}

			err := checkOwner(context.Background(), cfg, tc.format, DefaultBinaryPath)
			if gotTool != tc.wantTool {
				t.Errorf("tool = %q, want %q", gotTool, tc.wantTool)
			}
			if !slices.Equal(gotArgs, tc.wantArgs) {
				t.Errorf("args = %v, want %v", gotArgs, tc.wantArgs)
			}
			if !slices.Equal(gotEnv, fixedEnv()) {
				t.Errorf("env = %v, want %v", gotEnv, fixedEnv())
			}

			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("checkOwner unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("checkOwner error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestInstallExactArgsPerFormat(t *testing.T) {
	pkgPath := "/var/lib/opensase-update/packages/1.4.0/pkg.file"

	tests := []struct {
		name     string
		format   Format
		hasTools map[string]bool
		runOut   string
		runErr   error
		wantTool string
		wantArgs []string
		wantErr  string
	}{
		{
			name:     "deb",
			format:   FormatDeb,
			wantTool: "apt-get",
			wantArgs: []string{
				"-y",
				"-o", "DPkg::Lock::Timeout=300",
				"-o", "Dpkg::Options::=--force-confdef",
				"-o", "Dpkg::Options::=--force-confold",
				"install",
				pkgPath,
			},
		},
		{
			name:     "rpm with dnf",
			format:   FormatRPM,
			hasTools: map[string]bool{"dnf": true},
			wantTool: "dnf",
			wantArgs: []string{"install", "-y", pkgPath},
		},
		{
			name:     "rpm with zypper",
			format:   FormatRPM,
			hasTools: map[string]bool{"zypper": true},
			wantTool: "zypper",
			wantArgs: []string{"-n", "install", "--allow-unsigned-rpm", pkgPath},
		},
		{
			name:     "rpm missing both dnf and zypper",
			format:   FormatRPM,
			hasTools: map[string]bool{},
			wantErr:  "neither dnf nor zypper found",
		},
		{
			name:     "arch",
			format:   FormatArch,
			wantTool: "pacman",
			wantArgs: []string{"-U", "--noconfirm", pkgPath},
		},
		{
			name:     "apk",
			format:   FormatAPK,
			wantTool: "apk",
			wantArgs: []string{"add", "--wait", "300", "--no-network", "--allow-untrusted", pkgPath},
		},
		{
			name:     "install fails with last non-empty output line",
			format:   FormatDeb,
			runOut:   "Reading package lists...\nBuilding dependency tree...\nE: dpkg was interrupted\n\n   \n",
			runErr:   errors.New("exit status 100"),
			wantTool: "apt-get",
			wantArgs: []string{
				"-y",
				"-o", "DPkg::Lock::Timeout=300",
				"-o", "Dpkg::Options::=--force-confdef",
				"-o", "Dpkg::Options::=--force-confold",
				"install",
				pkgPath,
			},
			wantErr: "apt-get failed: E: dpkg was interrupted",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotTool string
			var gotArgs []string
			var gotEnv []string

			cfg := pkgManagerConfig{
				run: func(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
					gotEnv = append([]string(nil), env...)
					gotTool = name
					gotArgs = append([]string(nil), args...)
					return []byte(tc.runOut), tc.runErr
				},
				lookPath: func(name string) (string, error) {
					if tc.hasTools[name] {
						return "/usr/bin/" + name, nil
					}
					return "", exec.ErrNotFound
				},
				pacmanLockPath: filepath.Join(t.TempDir(), "db.lck"),
				pacmanLockPoll: 5 * time.Millisecond,
				pacmanLockWait: 50 * time.Millisecond,
				now:            time.Now,
			}

			err := installPackage(context.Background(), cfg, tc.format, pkgPath)
			if tc.wantTool != "" {
				if gotTool != tc.wantTool {
					t.Errorf("tool = %q, want %q", gotTool, tc.wantTool)
				}
				if !slices.Equal(gotArgs, tc.wantArgs) {
					t.Errorf("args = %v, want %v", gotArgs, tc.wantArgs)
				}
				if !slices.Equal(gotEnv, fixedEnv()) {
					t.Errorf("env = %v, want %v", gotEnv, fixedEnv())
				}
			}

			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("installPackage unexpected error: %v", err)
				}
				return
			}
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("installPackage error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestInstallIgnoresContextCancelOnceStarted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	started := make(chan struct{})
	release := make(chan struct{})
	var runnerCtxErr error

	cfg := pkgManagerConfig{
		run: func(cmdCtx context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
			close(started)
			<-release
			runnerCtxErr = cmdCtx.Err()
			return nil, nil
		},
	}

	done := make(chan error, 1)
	go func() {
		done <- installPackage(ctx, cfg, FormatDeb, "/tmp/pkg.deb")
	}()

	<-started
	cancel()
	close(release)

	if err := <-done; err != nil {
		t.Fatalf("installPackage failed after cancel: %v", err)
	}
	if runnerCtxErr != nil {
		t.Errorf("install command context was cancelled: %v", runnerCtxErr)
	}
}

func TestOwnerCheckRespectsContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})

	cfg := pkgManagerConfig{
		run: func(cmdCtx context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
			close(started)
			<-cmdCtx.Done()
			return nil, cmdCtx.Err()
		},
	}

	done := make(chan error, 1)
	go func() {
		done <- checkOwner(ctx, cfg, FormatDeb, DefaultBinaryPath)
	}()

	<-started
	cancel()

	err := <-done
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("checkOwner error = %v, want context.Canceled", err)
	}
}

func TestWaitForPacmanLock(t *testing.T) {
	t.Run("lock clears before timeout", func(t *testing.T) {
		lockPath := filepath.Join(t.TempDir(), "db.lck")
		if err := os.WriteFile(lockPath, nil, 0o644); err != nil {
			t.Fatalf("write db.lck: %v", err)
		}

		rmDone := make(chan struct{})
		go func() {
			defer close(rmDone)
			time.Sleep(15 * time.Millisecond)
			_ = os.Remove(lockPath)
		}()
		defer func() { <-rmDone }()

		err := waitForPacmanLock(context.Background(), lockPath, 5*time.Millisecond, 500*time.Millisecond, time.Now)
		if err != nil {
			t.Fatalf("waitForPacmanLock failed: %v", err)
		}
	})

	t.Run("lock stays until timeout", func(t *testing.T) {
		lockPath := filepath.Join(t.TempDir(), "db.lck")
		if err := os.WriteFile(lockPath, nil, 0o644); err != nil {
			t.Fatalf("write db.lck: %v", err)
		}

		err := waitForPacmanLock(context.Background(), lockPath, 5*time.Millisecond, 25*time.Millisecond, time.Now)
		if err == nil || err.Error() != "pacman is busy" {
			t.Fatalf("waitForPacmanLock error = %v, want %q", err, "pacman is busy")
		}
	})
}

func TestDefaultCommandRunnerFixedEnvAndNoPATHLookup(t *testing.T) {
	if _, err := lookupSystemTool("env"); err != nil {
		t.Skipf("env not found in system dirs: %v", err)
	}

	// Put a fake binary on PATH and a sentinel variable in the parent environment.
	fakeDir := t.TempDir()
	fakeTool := filepath.Join(fakeDir, "opensase-fake-tool-not-in-sysdirs")
	if err := os.WriteFile(fakeTool, []byte("#!/bin/sh\necho bad\n"), 0o755); err != nil {
		t.Fatalf("write fake tool: %v", err)
	}
	t.Setenv("PATH", fakeDir)
	t.Setenv("OPENSASE_TEST_LEAK", "must-not-appear")

	// The default runner must never resolve tools through $PATH.
	if _, err := defaultCommandRunner(context.Background(), fixedEnv(), "opensase-fake-tool-not-in-sysdirs"); err == nil {
		t.Fatal("defaultCommandRunner resolved tool from $PATH, want error")
	}

	// Running env from fixed system dirs must see ONLY the 6 fixed variables.
	out, err := defaultCommandRunner(context.Background(), fixedEnv(), "env")
	if err != nil {
		t.Fatalf("defaultCommandRunner(env) failed: %v", err)
	}
	got := nonEmptyLines(out)
	slices.Sort(got)
	want := fixedEnv()
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("child env = %v, want exact %v", got, want)
	}
}

func TestTailBufferKeepsLastBytes(t *testing.T) {
	b := newTailBuffer(8)
	chunks := []string{"123", "45", "6789", "ab", "cdefghij", "kl"}
	var all bytes.Buffer
	for _, c := range chunks {
		if _, err := b.Write([]byte(c)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		all.WriteString(c)
	}
	want := all.String()
	want = want[len(want)-8:]
	if got := string(b.Bytes()); got != want {
		t.Errorf("tailBuffer.Bytes() = %q, want %q", got, want)
	}
}
