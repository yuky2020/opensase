// Package version holds the release version of the binaries, set at build time with
// -ldflags "-X github.com/yuky2020/opensase/pkg/version.Version=1.1.0".
package version

import (
	"runtime/debug"
	"strconv"
	"strings"
)

// Version is the release version stamped at build time, or "dev" for development builds.
var Version = "dev"

// Release returns Version without a leading "v" when it is a release semver
// (MAJOR.MINOR.PATCH with optional -prerelease), else "".
func Release() string {
	v, ok := Parse(Version)
	if !ok {
		return ""
	}
	return v
}

// Client is the version a client reports to the Control Plane (posture clientVersion): the
// release stamped at build time, else the module version Go recorded from the VCS tag, else
// "dev". The Control Plane gates features on it (ADR-0059: isolate needs 1.1.0-rc.2), so the
// stamp wins: the release pipeline always sets it, the VCS tag depends on the checkout.
func Client() string {
	info, _ := debug.ReadBuildInfo()
	return clientVersion(Version, info)
}

func clientVersion(stamp string, info *debug.BuildInfo) string {
	if v, ok := Parse(stamp); ok {
		return v
	}
	if info != nil && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

// Parse strips a single leading "v" from s and reports whether the result is a valid
// release semver (MAJOR.MINOR.PATCH with optional -prerelease). It returns the
// normalized version without "v" and true, or ("", false) when s is invalid.
func Parse(s string) (string, bool) {
	v := strings.TrimPrefix(s, "v")
	if _, ok := parseSemver(v); !ok {
		return "", false
	}
	return v, true
}

// Newer reports whether semver a is newer than b (both without "v"; prerelease lower than
// release; invalid input -> false).
func Newer(a, b string) bool {
	sa, ok := parseSemver(a)
	if !ok {
		return false
	}
	sb, ok := parseSemver(b)
	if !ok {
		return false
	}
	if sa.major != sb.major {
		return sa.major > sb.major
	}
	if sa.minor != sb.minor {
		return sa.minor > sb.minor
	}
	if sa.patch != sb.patch {
		return sa.patch > sb.patch
	}
	switch {
	case len(sa.pre) == 0 && len(sb.pre) == 0:
		return false
	case len(sa.pre) == 0:
		return true
	case len(sb.pre) == 0:
		return false
	}
	for i := 0; i < len(sa.pre) && i < len(sb.pre); i++ {
		if sa.pre[i] == sb.pre[i] {
			continue
		}
		aNum := isDigits(sa.pre[i])
		bNum := isDigits(sb.pre[i])
		switch {
		case aNum && bNum:
			if len(sa.pre[i]) != len(sb.pre[i]) {
				return len(sa.pre[i]) > len(sb.pre[i])
			}
			return sa.pre[i] > sb.pre[i]
		case aNum != bNum:
			// SemVer 2.0.0: numeric identifiers always have lower precedence than non-numeric.
			return !aNum
		default:
			return sa.pre[i] > sb.pre[i]
		}
	}
	return len(sa.pre) > len(sb.pre)
}

type semver struct {
	major uint64
	minor uint64
	patch uint64
	pre   []string
}

func parseSemver(s string) (semver, bool) {
	if s == "" {
		return semver{}, false
	}
	core, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	major, ok := parseUintNoLeadingZero(parts[0])
	if !ok {
		return semver{}, false
	}
	minor, ok := parseUintNoLeadingZero(parts[1])
	if !ok {
		return semver{}, false
	}
	patch, ok := parseUintNoLeadingZero(parts[2])
	if !ok {
		return semver{}, false
	}
	var preParts []string
	if hasPre {
		if pre == "" {
			return semver{}, false
		}
		preParts = strings.Split(pre, ".")
		for _, id := range preParts {
			if !validPreID(id) {
				return semver{}, false
			}
		}
	}
	return semver{major: major, minor: minor, patch: patch, pre: preParts}, true
}

func parseUintNoLeadingZero(s string) (uint64, bool) {
	if !isDigits(s) {
		return 0, false
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validPreID(s string) bool {
	if s == "" {
		return false
	}
	allDigits := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-':
			allDigits = false
		default:
			return false
		}
	}
	if allDigits && len(s) > 1 && s[0] == '0' {
		return false
	}
	return true
}
