// Package isolation is the isolation node agent (ADR-0059): it enrols with the Control
// Plane, keeps a link to every Edge it serves, and runs one disposable browser container per
// session. The container has no network: it reaches the agent only through a Unix socket in
// its session directory.
package isolation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Container limits (ADR-0059).
const (
	containerLabel  = "opensase.isolation=1"
	containerPrefix = "opensase-iso-"
	containerMemory = "1g"
	containerCPUs   = "1"
	containerPIDs   = "512"
	socketMount     = "/run/opensase"
)

// SessionSpec is one session's container.
type SessionSpec struct {
	ID        string // session ID (hex)
	SocketDir string // host directory mounted at /run/opensase
	Image     string
	Runtime   string // OCI runtime ("" default, "runsc" for gVisor)
	Seccomp   string // seccomp profile path ("" runtime default)
	Width     int
	Height    int
}

// Runtime starts and stops session containers.
type Runtime interface {
	// Start starts the container of s and returns its ID.
	Start(ctx context.Context, s SessionSpec) (string, error)
	// Stop removes the container of session id (idempotent).
	Stop(ctx context.Context, id string) error
	// List returns the session IDs of the running session containers.
	List(ctx context.Context) ([]string, error)
}

// ImageInfo is implemented by runtimes that can read the session image's labels.
type ImageInfo interface {
	ChromiumInfo(ctx context.Context, image string) (version string, built time.Time, err error)
}

// cliRuntime runs containers with the podman or docker CLI.
type cliRuntime struct {
	Bin string
	run func(ctx context.Context, bin string, args ...string) ([]byte, error)
}

// NewCLIRuntime returns a Runtime driving bin ("podman" or "docker").
func NewCLIRuntime(bin string) (Runtime, error) {
	if bin != "podman" && bin != "docker" {
		return nil, fmt.Errorf("isolation: container CLI %q: want podman or docker", bin)
	}
	return &cliRuntime{Bin: bin, run: runCLI}, nil
}

func runCLI(ctx context.Context, bin string, args ...string) ([]byte, error) {
	var out, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // G204: bin is podman or docker; args built from validated session specs
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s %s: %w: %s", bin, args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}

// runArgs is the container command line of s.
func runArgs(s SessionSpec) ([]string, error) {
	if !validSessionID(s.ID) {
		return nil, fmt.Errorf("isolation: invalid session id %q", s.ID)
	}
	if s.Image == "" || strings.HasPrefix(s.Image, "-") || s.SocketDir == "" || strings.ContainsAny(s.SocketDir, ":,") {
		return nil, errors.New("isolation: session image and socket directory required")
	}
	a := []string{
		"run", "--rm", "-d",
		"--name", containerPrefix + s.ID,
		"--label", containerLabel,
		"--label", "opensase.session=" + s.ID,
		"--network", "none",
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
	}
	if s.Seccomp != "" {
		a = append(a, "--security-opt", "seccomp="+s.Seccomp)
	}
	a = append(a,
		"--memory", containerMemory,
		"--cpus", containerCPUs,
		"--pids-limit", containerPIDs,
		"--tmpfs", "/tmp:size=256m,mode=1777",
		"--tmpfs", "/home/chrome:size=512m,uid=1000,gid=1000,mode=0700",
		"-v", s.SocketDir+":"+socketMount,
		"-e", "OPENSASE_WIDTH="+strconv.Itoa(s.Width),
		"-e", "OPENSASE_HEIGHT="+strconv.Itoa(s.Height),
	)
	if s.Runtime != "" {
		a = append(a, "--runtime", s.Runtime)
	}
	return append(a, s.Image), nil
}

func (r *cliRuntime) Start(ctx context.Context, s SessionSpec) (string, error) {
	args, err := runArgs(s)
	if err != nil {
		return "", err
	}
	out, err := r.run(ctx, r.Bin, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (r *cliRuntime) Stop(ctx context.Context, id string) error {
	if !validSessionID(id) {
		return fmt.Errorf("isolation: invalid session id %q", id)
	}
	_, err := r.run(ctx, r.Bin, "rm", "-f", containerPrefix+id)
	return err
}

func (r *cliRuntime) List(ctx context.Context) ([]string, error) {
	out, err := r.run(ctx, r.Bin, "ps", "-a", "--filter", "label="+containerLabel, "--format", "{{.Names}}")
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, line := range strings.Split(string(out), "\n") {
		if id, ok := strings.CutPrefix(strings.TrimSpace(line), containerPrefix); ok && validSessionID(id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// ChromiumInfo reads the image labels org.opensase.chromium.version and
// org.opensase.chromium.built (RFC 3339).
func (r *cliRuntime) ChromiumInfo(ctx context.Context, image string) (string, time.Time, error) {
	if strings.HasPrefix(image, "-") {
		return "", time.Time{}, errors.New("isolation: invalid image")
	}
	out, err := r.run(ctx, r.Bin, "image", "inspect", "--format",
		`{{index .Config.Labels "org.opensase.chromium.version"}}|{{index .Config.Labels "org.opensase.chromium.built"}}`, image)
	if err != nil {
		return "", time.Time{}, err
	}
	v, b, _ := strings.Cut(strings.TrimSpace(string(out)), "|")
	built, _ := time.Parse(time.RFC3339, b)
	return v, built, nil
}

// sessionIDPattern is the Edge's session IDs (lowercase hex), safe in container names and
// paths.
var sessionIDPattern = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

func validSessionID(id string) bool { return sessionIDPattern.MatchString(id) }
