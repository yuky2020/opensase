//go:build linux

package linuxupdate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAssetName(t *testing.T) {
	tests := []struct {
		name   string
		format Format
		ver    string
		want   string
	}{
		{name: "deb release", format: FormatDeb, ver: "1.4.0", want: "opensase_1.4.0_amd64.deb"},
		{name: "deb rc", format: FormatDeb, ver: "1.4.0-rc.1", want: "opensase_1.4.0-rc.1_amd64.deb"},
		{name: "rpm release", format: FormatRPM, ver: "1.4.0", want: "opensase-1.4.0-1.x86_64.rpm"},
		{name: "rpm rc", format: FormatRPM, ver: "1.4.0-rc.1", want: "opensase-1.4.0.rc.1-1.x86_64.rpm"},
		{name: "arch release", format: FormatArch, ver: "1.4.0", want: "opensase-1.4.0-1-x86_64.pkg.tar.zst"},
		{name: "arch rc", format: FormatArch, ver: "1.4.0-rc.1", want: "opensase-1.4.0_rc.1-1-x86_64.pkg.tar.zst"},
		{name: "apk release", format: FormatAPK, ver: "1.4.0", want: "opensase-1.4.0-r0.apk"},
		{name: "apk rc", format: FormatAPK, ver: "1.4.0-rc.1", want: "opensase-1.4.0_rc1-r0.apk"},
		{name: "apk beta", format: FormatAPK, ver: "1.4.0-beta.2", want: "opensase-1.4.0_beta2-r0.apk"},
		{name: "apk alpha", format: FormatAPK, ver: "1.4.0-alpha.10", want: "opensase-1.4.0_alpha10-r0.apk"},
		{name: "apk pre", format: FormatAPK, ver: "1.4.0-pre.3", want: "opensase-1.4.0_pre3-r0.apk"},
		{name: "leading v normalized", format: FormatDeb, ver: "v1.4.0", want: "opensase_1.4.0_amd64.deb"},
		{name: "unknown format", format: Format("snap"), ver: "1.4.0", want: ""},
		{name: "empty version", format: FormatDeb, ver: "", want: ""},
		{name: "invalid version", format: FormatDeb, ver: "../evil", want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := AssetName(tc.format, tc.ver); got != tc.want {
				t.Errorf("AssetName(%q, %q) = %q, want %q", tc.format, tc.ver, got, tc.want)
			}
		})
	}
}

func TestDetect(t *testing.T) {
	tests := []struct {
		name       string
		arch       string
		withOstree bool
		exePath    string
		exeErr     error
		markerText string
		markerMode string // "", "missing", "symlink", "dir"
		wantFormat Format
		wantOK     bool
	}{
		{
			name:       "deb supported",
			arch:       "amd64",
			exePath:    DefaultBinaryPath,
			markerText: "deb\n",
			wantFormat: FormatDeb,
			wantOK:     true,
		},
		{
			name:       "rpm supported",
			arch:       "amd64",
			exePath:    DefaultBinaryPath,
			markerText: "rpm",
			wantFormat: FormatRPM,
			wantOK:     true,
		},
		{
			name:       "arch supported",
			arch:       "amd64",
			exePath:    DefaultBinaryPath,
			markerText: "arch\n",
			wantFormat: FormatArch,
			wantOK:     true,
		},
		{
			name:       "apk supported",
			arch:       "amd64",
			exePath:    DefaultBinaryPath,
			markerText: "apk\n",
			wantFormat: FormatAPK,
			wantOK:     true,
		},
		{
			name:       "non-amd64 refused",
			arch:       "arm64",
			exePath:    DefaultBinaryPath,
			markerText: "deb\n",
			wantOK:     false,
		},
		{
			name:       "ostree system refused",
			arch:       "amd64",
			withOstree: true,
			exePath:    DefaultBinaryPath,
			markerText: "rpm\n",
			wantOK:     false,
		},
		{
			name:       "wrong executable path refused",
			arch:       "amd64",
			exePath:    "/usr/local/bin/opensased",
			markerText: "deb\n",
			wantOK:     false,
		},
		{
			name:       "executable lookup error refused",
			arch:       "amd64",
			exeErr:     errors.New("proc unavailable"),
			markerText: "deb\n",
			wantOK:     false,
		},
		{
			name:       "missing marker refused",
			arch:       "amd64",
			exePath:    DefaultBinaryPath,
			markerMode: "missing",
			wantOK:     false,
		},
		{
			name:       "unknown marker format refused",
			arch:       "amd64",
			exePath:    DefaultBinaryPath,
			markerText: "flatpak\n",
			wantOK:     false,
		},
		{
			name:       "symlink marker refused",
			arch:       "amd64",
			exePath:    DefaultBinaryPath,
			markerText: "deb\n",
			markerMode: "symlink",
			wantOK:     false,
		},
		{
			name:       "directory marker refused",
			arch:       "amd64",
			exePath:    DefaultBinaryPath,
			markerMode: "dir",
			wantOK:     false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ostreePath := filepath.Join(dir, "ostree-booted")
			if tc.withOstree {
				if err := os.WriteFile(ostreePath, nil, 0o644); err != nil {
					t.Fatalf("create ostree marker: %v", err)
				}
			}

			markerPath := filepath.Join(dir, "package-format")
			switch tc.markerMode {
			case "":
				if err := os.WriteFile(markerPath, []byte(tc.markerText), 0o644); err != nil {
					t.Fatalf("write marker: %v", err)
				}
			case "missing":
				// Leave markerPath absent.
			case "symlink":
				target := filepath.Join(dir, "real-marker")
				if err := os.WriteFile(target, []byte(tc.markerText), 0o644); err != nil {
					t.Fatalf("write symlink target: %v", err)
				}
				if err := os.Symlink(target, markerPath); err != nil {
					t.Fatalf("create marker symlink: %v", err)
				}
			case "dir":
				if err := os.Mkdir(markerPath, 0o755); err != nil {
					t.Fatalf("create marker dir: %v", err)
				}
			}

			gotFormat, gotOK := detect(detectConfig{
				arch:       tc.arch,
				ostreePath: ostreePath,
				binaryPath: DefaultBinaryPath,
				markerPath: markerPath,
				executable: func() (string, error) {
					return tc.exePath, tc.exeErr
				},
			})
			if gotOK != tc.wantOK || gotFormat != tc.wantFormat {
				t.Errorf("detect() = (%q, %v), want (%q, %v)", gotFormat, gotOK, tc.wantFormat, tc.wantOK)
			}
		})
	}
}
