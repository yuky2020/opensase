// Command isolation runs an OpenSASE isolation node (remote browser isolation, ADR-0059): one
// disposable Chromium per session, streamed to the user's browser.
//
//	isolation keygen -out ticket.key            # Ed25519 ticket key; prints the public key
//	isolation ticket -key ticket.key -url URL   # one ticket, for tests and admin investigations
//	isolation serve -tls-cert node.crt -tls-key node.key -ticket-keys edges.pub ...
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/yuky2020/opensase/internal/isolation"
	"github.com/yuky2020/opensase/internal/isolation/node"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

func main() {
	cmd, args := "serve", os.Args[1:]
	if len(args) > 0 && (args[0] == "serve" || args[0] == "keygen" || args[0] == "ticket") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "keygen":
		err = keygen(args)
	case "ticket":
		err = ticket(args)
	default:
		err = serve(args)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "isolation:", err)
		os.Exit(1)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "ticket.key", "private key file to create (mode 0600)")
	_ = fs.Parse(args)
	priv, pub, err := isolation.GenerateTicketKey()
	if err != nil {
		return err
	}
	defer clear(priv)
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(priv); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Println(pub)
	return nil
}

func ticket(args []string) error {
	fs := flag.NewFlagSet("ticket", flag.ExitOnError)
	keyFile := fs.String("key", "ticket.key", "private ticket key file")
	node := fs.String("node", "https://isolation.example.com:8445", "isolation node base URL")
	target := fs.String("url", "", "URL to open in the isolated browser")
	tenant := fs.String("tenant", "admin", "tenant recorded in the session log")
	device := fs.String("device", "opensase-admin", "device recorded in the session log")
	ttl := fs.Duration("ttl", time.Minute, "ticket lifetime (at most 2m)")
	readOnly := fs.Bool("read-only", true, "read-only session: no form posts, uploads or WebSockets leave the isolated browser")
	_ = fs.Parse(args)
	priv, err := isolation.LoadTicketKey(*keyFile)
	if err != nil {
		return err
	}
	defer clear(priv)
	t, err := isolation.IssueTicketOpts(priv, isolation.Ticket{Tenant: *tenant, Device: *device, URL: *target, ReadOnly: *readOnly}, time.Now(), *ttl)
	if err != nil {
		return err
	}
	fmt.Println(isolation.OpenURL(*node, t))
	return nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", ":8445", "HTTPS listen address of the viewer")
	certFile := fs.String("tls-cert", "", "TLS certificate (PEM) of the node, trusted by users' browsers")
	keyFile := fs.String("tls-key", "", "TLS private key (PEM)")
	ticketKeys := fs.String("ticket-keys", "", "file of base64 Ed25519 public keys allowed to sign tickets (one per Edge)")
	mode := fs.String("launcher", "docker", "how Chromium runs: docker (one container per session) or local (development only)")
	image := fs.String("image", "chromedp/headless-shell:stable", "docker launcher: Chromium image with DevTools on port 9222")
	runtime := fs.String("runtime", "", "docker launcher: container runtime, runsc for gVisor (recommended)")
	network := fs.String("network", "", "docker launcher: network of the browser containers (internet egress only, through the Edge web path)")
	allowICC := fs.Bool("allow-shared-network", false, "docker launcher: start even when session containers can reach each other (testing only)")
	memory := fs.String("memory", "768m", "docker launcher: memory limit per session")
	cpus := fs.String("cpus", "1", "docker launcher: CPU limit per session")
	chrome := fs.String("chrome", "", "local launcher: Chromium binary")
	proxy := fs.String("proxy", "", "Chromium --proxy-server: the egress path of isolated browsers, e.g. http://edge-proxy:3128")
	quality := fs.Int64("jpeg-quality", 60, "JPEG quality of frames, 1-100: lower saves bandwidth (about 10 Mbit/s at 70 while scrolling, 1280x720)")
	noSandbox := fs.Bool("no-sandbox", false, "turn off Chromium's own sandbox (only inside a container that cannot run it)")
	maxSessions := fs.Int("max-sessions", 8, "most concurrent sessions (size it from measured memory per session)")
	idle := fs.Duration("idle", node.DefaultIdleTimeout, "close a session with no viewer for this long")
	maxLife := fs.Duration("max-lifetime", node.DefaultMaxLifetime, "close every session after this long")
	debug := fs.Bool("debug", false, "debug logging")
	_ = fs.Parse(args)

	lvl := slog.LevelInfo
	if *debug {
		lvl = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	if *certFile == "" || *keyFile == "" || *ticketKeys == "" {
		return errors.New("-tls-cert, -tls-key and -ticket-keys are required")
	}
	keys, err := isolation.LoadTicketPublicKeys(*ticketKeys)
	if err != nil {
		return err
	}
	ver, err := isolation.NewVerifier(keys, 0)
	if err != nil {
		return err
	}
	launcher, err := node.NewChromeLauncher(node.ChromeConfig{
		Mode: *mode, ExecPath: *chrome, Image: *image, Runtime: *runtime, Network: *network,
		Memory: *memory, CPUs: *cpus, Proxy: *proxy, NoSandbox: *noSandbox, Quality: *quality, Log: log,
	})
	if err != nil {
		return err
	}
	if *mode == "docker" {
		if err := node.CheckNetwork(context.Background(), *network); err != nil {
			if !*allowICC {
				return err
			}
			log.Warn("session containers can reach each other", "err", err)
		}
	}
	if *mode == "local" {
		log.Warn("local launcher: Chromium runs on this host without a per-session container; development only")
	}
	mgr, err := node.NewManager(node.ManagerConfig{
		Launcher: launcher, Verifier: ver, MaxSessions: *maxSessions, IdleTimeout: *idle, MaxLifetime: *maxLife, Log: log,
	})
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go mgr.Run(ctx)

	srv := &http.Server{
		Addr:              *listen,
		Handler:           node.NewServer(mgr, log),
		TLSConfig:         pqsession.Harden(&tls.Config{Certificates: []tls.Certificate{cert}}),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("isolation node listening", "addr", *listen, "launcher", *mode, "max_sessions", *maxSessions)
	if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
