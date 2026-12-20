package version

import (
	"runtime/debug"
	"testing"
)

func TestRelease(t *testing.T) {
	orig := Version
	t.Cleanup(func() { Version = orig })

	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "dev", in: "dev", want: ""},
		{name: "empty", in: "", want: ""},
		{name: "plain semver", in: "1.1.0", want: "1.1.0"},
		{name: "leading v", in: "v1.1.0", want: "1.1.0"},
		{name: "zero major", in: "0.9.3", want: "0.9.3"},
		{name: "prerelease", in: "1.2.0-rc.1", want: "1.2.0-rc.1"},
		{name: "leading v prerelease", in: "v1.2.0-rc.1", want: "1.2.0-rc.1"},
		{name: "prerelease with hyphen", in: "1.2.0-beta-1.2", want: "1.2.0-beta-1.2"},
		{name: "prerelease zero numeric", in: "1.2.0-0", want: "1.2.0-0"},
		{name: "prerelease alphanumeric leading zero", in: "1.2.0-01a", want: "1.2.0-01a"},
		{name: "double v rejected", in: "vv1.1.0", want: ""},
		{name: "uppercase V rejected", in: "V1.1.0", want: ""},
		{name: "missing patch", in: "1.1", want: ""},
		{name: "extra component", in: "1.1.0.1", want: ""},
		{name: "leading zero major", in: "01.1.0", want: ""},
		{name: "leading zero minor", in: "1.01.0", want: ""},
		{name: "leading zero patch", in: "1.1.01", want: ""},
		{name: "leading zero numeric prerelease", in: "1.1.0-rc.01", want: ""},
		{name: "empty prerelease", in: "1.1.0-", want: ""},
		{name: "empty prerelease identifier", in: "1.1.0-rc..1", want: ""},
		{name: "trailing dot prerelease", in: "1.1.0-rc.", want: ""},
		{name: "build metadata rejected", in: "1.1.0+dirty", want: ""},
		{name: "commit hash", in: "abcdef012345", want: ""},
		{name: "whitespace rejected", in: " 1.1.0 ", want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			Version = tc.in
			if got := Release(); got != tc.want {
				t.Fatalf("Release() with Version=%q = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestNewer(t *testing.T) {
	tests := []struct {
		name string
		a    string
		b    string
		want bool
	}{
		{name: "equal release", a: "1.1.0", b: "1.1.0", want: false},
		{name: "equal prerelease", a: "1.1.0-rc.1", b: "1.1.0-rc.1", want: false},
		{name: "higher major", a: "2.0.0", b: "1.9.9", want: true},
		{name: "lower major", a: "1.9.9", b: "2.0.0", want: false},
		{name: "higher minor", a: "1.2.0", b: "1.1.9", want: true},
		{name: "lower minor", a: "1.1.9", b: "1.2.0", want: false},
		{name: "higher patch", a: "1.1.2", b: "1.1.1", want: true},
		{name: "lower patch", a: "1.1.1", b: "1.1.2", want: false},
		{name: "multi-digit numeric comparison", a: "1.10.0", b: "1.2.0", want: true},
		{name: "release newer than prerelease", a: "1.1.0", b: "1.1.0-rc.1", want: true},
		{name: "prerelease older than release", a: "1.1.0-rc.1", b: "1.1.0", want: false},
		{name: "higher prerelease numeric", a: "1.1.0-rc.10", b: "1.1.0-rc.2", want: true},
		{name: "lower prerelease numeric", a: "1.1.0-rc.2", b: "1.1.0-rc.10", want: false},
		{name: "non-numeric prerelease newer than numeric", a: "1.1.0-alpha", b: "1.1.0-1", want: true},
		{name: "numeric prerelease older than non-numeric", a: "1.1.0-1", b: "1.1.0-alpha", want: false},
		{name: "lexical prerelease order", a: "1.1.0-beta", b: "1.1.0-alpha", want: true},
		{name: "more prerelease fields newer", a: "1.1.0-alpha.1", b: "1.1.0-alpha", want: true},
		{name: "fewer prerelease fields older", a: "1.1.0-alpha", b: "1.1.0-alpha.1", want: false},
		{name: "leading v on a invalid", a: "v1.2.0", b: "1.1.0", want: false},
		{name: "leading v on b invalid", a: "1.2.0", b: "v1.1.0", want: false},
		{name: "dev a invalid", a: "dev", b: "1.0.0", want: false},
		{name: "dev b invalid", a: "1.0.0", b: "dev", want: false},
		{name: "empty inputs invalid", a: "", b: "", want: false},
		{name: "build metadata invalid", a: "1.2.0+dirty", b: "1.1.0", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Newer(tc.a, tc.b); got != tc.want {
				t.Fatalf("Newer(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestClientVersion(t *testing.T) {
	build := func(v string) *debug.BuildInfo { return &debug.BuildInfo{Main: debug.Module{Version: v}} }
	tests := []struct {
		name  string
		stamp string
		info  *debug.BuildInfo
		want  string
	}{
		{"release stamp wins over the VCS version", "1.1.0", build("v1.0.9"), "1.1.0"},
		{"stamp with v prefix", "v1.2.3", nil, "1.2.3"},
		{"prerelease stamp", "1.1.0-rc.1", nil, "1.1.0-rc.1"},
		{"no stamp: VCS version", "dev", build("v1.1.0"), "v1.1.0"},
		{"no stamp, devel build", "dev", build("(devel)"), "dev"},
		{"no stamp, no build info", "dev", nil, "dev"},
		{"invalid stamp falls back", "nightly", build(""), "dev"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := clientVersion(tt.stamp, tt.info); got != tt.want {
				t.Fatalf("clientVersion(%q) = %q, want %q", tt.stamp, got, tt.want)
			}
		})
	}
}
