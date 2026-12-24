//go:build linux

// Package linuxupdate implements self-update for OpenSASE Linux packages.
package linuxupdate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/yuky2020/opensase/pkg/version"
)

// Format identifies the Linux package format installed on the host.
type Format string

const (
	FormatDeb  Format = "deb"
	FormatRPM  Format = "rpm"
	FormatArch Format = "arch"
	FormatAPK  Format = "apk"
)

// Default filesystem paths used on Linux hosts.
const (
	DefaultRequestPath    = "/var/lib/opensase/install-request.json"
	DefaultStatePath      = "/var/lib/opensase-update/state.json"
	DefaultPackagesDir    = "/var/lib/opensase-update/packages"
	DefaultLockPath       = "/var/lib/opensase-update/lock"
	DefaultMarkerPath     = "/usr/lib/opensase/package-format"
	DefaultBinaryPath     = "/usr/bin/opensased"
	DefaultOstreePath     = "/run/ostree-booted"
	DefaultSystemdPath    = "/run/systemd/system"
	DefaultPacmanLockPath = "/var/lib/pacman/db.lck"
)

const maxMarkerBytes = 64

// AssetName returns the release package file name for f and ver, or "" when
// the format or version is invalid.
func AssetName(f Format, ver string) string {
	v, ok := version.Parse(ver)
	if !ok {
		return ""
	}
	switch f {
	case FormatDeb:
		return fmt.Sprintf("opensase_%s_amd64.deb", v)
	case FormatRPM:
		// The release workflow renames "~" to "." before computing SHA256SUMS.
		return fmt.Sprintf("opensase-%s-1.x86_64.rpm", strings.ReplaceAll(v, "-", "."))
	case FormatArch:
		return fmt.Sprintf("opensase-%s-1-x86_64.pkg.tar.zst", strings.ReplaceAll(v, "-", "_"))
	case FormatAPK:
		return fmt.Sprintf("opensase-%s-r0.apk", apkVersion(v))
	default:
		return ""
	}
}

// apkVersion matches APKBUILD's transformation: 1.4.0-rc.1 -> 1.4.0_rc1.
func apkVersion(v string) string {
	dash := strings.LastIndexByte(v, '-')
	if dash < 0 {
		return v
	}
	core := v[:dash]
	pre := v[dash+1:]
	for _, prefix := range []string{"alpha", "beta", "pre", "rc"} {
		if !strings.HasPrefix(pre, prefix) {
			continue
		}
		rest := strings.TrimPrefix(pre[len(prefix):], ".")
		if isASCIIOnlyDigits(rest) {
			return core + "_" + prefix + rest
		}
	}
	return v
}

func isASCIIOnlyDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

type detectConfig struct {
	arch       string
	ostreePath string
	binaryPath string
	markerPath string
	executable func() (string, error)
}

// Detect reports the package format when self-update is supported on this host.
// It returns false on non-amd64 hosts, on ostree systems, when the running
// binary is not /usr/bin/opensased, or when the marker file is missing or invalid.
func Detect() (Format, bool) {
	return detect(detectConfig{})
}

func detect(cfg detectConfig) (Format, bool) {
	arch := cfg.arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	if arch != "amd64" {
		return "", false
	}

	ostreePath := cfg.ostreePath
	if ostreePath == "" {
		ostreePath = DefaultOstreePath
	}
	if _, err := os.Lstat(ostreePath); !errors.Is(err, os.ErrNotExist) {
		return "", false
	}

	binaryPath := cfg.binaryPath
	if binaryPath == "" {
		binaryPath = DefaultBinaryPath
	}
	execFn := cfg.executable
	if execFn == nil {
		execFn = os.Executable
	}
	exe, err := execFn()
	if err != nil || filepath.Clean(exe) != binaryPath {
		return "", false
	}

	markerPath := cfg.markerPath
	if markerPath == "" {
		markerPath = DefaultMarkerPath
	}
	f, err := readMarker(markerPath)
	if err != nil {
		return "", false
	}
	return f, true
}

func parseFormat(raw string) (Format, bool) {
	switch Format(strings.TrimSpace(raw)) {
	case FormatDeb:
		return FormatDeb, true
	case FormatRPM:
		return FormatRPM, true
	case FormatArch:
		return FormatArch, true
	case FormatAPK:
		return FormatAPK, true
	default:
		return "", false
	}
}

func readMarker(path string) (Format, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: marker path comes from config
	if err != nil {
		return "", err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("package format marker is not a regular file")
	}
	if info.Size() > maxMarkerBytes {
		return "", errors.New("package format marker is too large")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxMarkerBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxMarkerBytes {
		return "", errors.New("package format marker is too large")
	}
	format, ok := parseFormat(string(data))
	if !ok {
		return "", errors.New("unknown package format in marker")
	}
	return format, nil
}
