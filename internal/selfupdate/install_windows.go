//go:build windows

package selfupdate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sys/windows"
)

const updateDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// secureDir creates path and applies a protected DACL granting full control only to
// SYSTEM and Administrators, with inheritance blocked.
func secureDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return fmt.Errorf("create update directory: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString(updateDirSDDL)
	if err != nil {
		return fmt.Errorf("parse security descriptor: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract DACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("set directory ACL: %w", err)
	}
	runtime.KeepAlive(sd)
	return nil
}

// Install launches msiexec.exe detached so it survives the OpenSASE service being
// stopped during the upgrade. It returns as soon as the installer process has started.
func Install(ctx context.Context, msiPath, logPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// The System32 path comes from the OS, not from the environment.
	sysDir, err := windows.GetSystemDirectory()
	if err != nil || sysDir == "" {
		return fmt.Errorf("locate System32: %w", err)
	}
	msiexec := filepath.Join(sysDir, "msiexec.exe")

	// WithoutCancel: msiexec stops this service during upgrade, which cancels ctx;
	// exec.CommandContext must not terminate the detached installer on shutdown.
	newCmd := func(flags uint32) *exec.Cmd {
		cmd := exec.CommandContext(context.WithoutCancel(ctx), msiexec, "/i", msiPath, "/qn", "/norestart", "/l*v", logPath) //nolint:gosec // G204: System32\msiexec.exe with a verified MSI under a protected directory
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags}
		return cmd
	}
	detached := uint32(windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS)
	cmd := newCmd(detached | windows.CREATE_BREAKAWAY_FROM_JOB)
	if err := cmd.Start(); err != nil {
		// The service may run in a job that forbids breakaway; msiexec then still runs as
		// a detached process (the Windows Installer service does the actual install).
		cmd = newCmd(detached)
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("start msiexec: %w", err)
		}
	}
	_ = cmd.Process.Release()
	return nil
}
