// Command isolation-node runs an OpenSASE isolation node (ADR-0059): it enrols with the
// Control Plane, dials every Edge it serves and runs one disposable Chromium container per
// remote browser session.
//
//	isolation-node -control-url https://cp:9443#sha256=<root fingerprint> \
//	  -provisioning-key-file /run/secrets/isolation_key -state-dir /var/lib/opensase-isolation \
//	  -image opensase/isolation-session:1.1.0 -container-cli podman -runtime runsc
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/yuky2020/opensase/internal/isolation"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "isolation-node:", err)
		os.Exit(1)
	}
}

func run() error {
	control := flag.String("control-url", "", "Control Plane URL, e.g. https://cp:9443 (optionally #sha256=<root CA fingerprint> for the first contact)")
	keyFile := flag.String("provisioning-key-file", "", "file holding the node provisioning key (first enrolment only; or env OPENSASE_ISOLATION_KEY)")
	state := flag.String("state-dir", "/var/lib/opensase-isolation", "state directory (0700): node key, certificate, root CA, session sockets")
	sessions := flag.Int("sessions", isolation.DefaultSessions, "concurrent sessions (about 1 vCPU and 1 GB each)")
	image := flag.String("image", "", "session image (opensase/isolation-session:<version>)")
	converter := flag.String("converter-image", "", "converter image for safe copies of downloads (opensase/isolation-converter:<version>; default: none)")
	cli := flag.String("container-cli", "podman", "container CLI: podman or docker")
	runtime := flag.String("runtime", "", `OCI runtime for session containers: "" (default) or "runsc" (gVisor, recommended)`)
	seccomp := flag.String("seccomp", "", "seccomp profile for session containers (default: the runtime's)")
	roots := flag.String("inspection-roots", "", "fallback directory of <tenant>.pem web inspection roots (opensasectl inspection-ca), used only when the Edge sends no root with the session")
	debug := flag.Bool("debug", false, "debug logging")
	flag.Parse()
	if *control == "" || *image == "" {
		return errors.New("-control-url and -image are required")
	}
	if *runtime != "" && *runtime != "runsc" {
		return fmt.Errorf("-runtime %q: want \"\" or \"runsc\"", *runtime)
	}
	lvl := slog.LevelInfo
	if *debug {
		lvl = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	slog.SetDefault(log)

	// The key never comes from the command line (visible in ps).
	key := os.Getenv("OPENSASE_ISOLATION_KEY")
	if *keyFile != "" {
		b, err := os.ReadFile(*keyFile)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("-provisioning-key-file: %w", err)
		}
		if k := strings.TrimSpace(string(b)); k != "" {
			key = k
		}
		clear(b)
	}
	rt, err := isolation.NewCLIRuntime(*cli)
	if err != nil {
		return err
	}
	if *runtime == "" {
		log.Warn("session containers run without gVisor; -runtime runsc is recommended")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	n, err := isolation.New(ctx, isolation.Config{
		ControlURL: *control, ProvisioningKey: key, StateDir: *state, Sessions: *sessions,
		Image: *image, OCIRuntime: *runtime, Seccomp: *seccomp, ConverterImage: *converter, InspectionRoots: *roots, Runtime: rt, Version: version, Logger: log,
	})
	if err != nil {
		return err
	}
	return n.Run(ctx)
}
