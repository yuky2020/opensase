// Command loadgen simulates many enrolled OpenSASE client devices in a single process
// against the local dev stack (ADR-0037). Each device runs mobile.Engine over a user-space
// WireGuard/gVisor TUN (netstack.CreateNetTUN) and sends HTTPS traffic through the real
// post-quantum tunnel and Edge to measure connect time, request latency and throughput.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/yuky2020/opensase/mobile"
)

const (
	modeLatency  = "latency"
	modeDownload = "download"
	modeUpload   = "upload"

	defaultTarget     = "https://198.51.100.10/"
	defaultOriginHost = "198.51.100.10"
	defaultOriginSNI  = "example.com"
	defaultSize       = 1 << 20

	requestTimeout   = 30 * time.Second
	retryBackoff     = 50 * time.Millisecond
	progressInterval = 10 * time.Second
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type config struct {
	controlURL  string
	keyFile     string
	stateDir    string
	devices     int
	ramp        time.Duration
	duration    time.Duration
	concurrency int
	target      string
	targetURL   *url.URL
	hostHeader  string
	caFiles     stringList
	mode        string
	size        int64
	jsonOut     bool
}

type noopPlatform struct {
	errors *atomic.Int64
}

var _ mobile.Platform = noopPlatform{}

func (noopPlatform) ConnectionOwnerUID(int, string, int, string, int) int { return -1 }
func (noopPlatform) PackagesForUID(int) string                            { return "" }
func (noopPlatform) Protect(int) bool                                     { return true }
func (p noopPlatform) OnEvent(kind, _ string) {
	if kind == "error" && p.errors != nil {
		p.errors.Add(1)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

type tunnelConfig struct {
	IPv4 string   `json:"ipv4"`
	IPv6 string   `json:"ipv6"`
	DNS  []string `json:"dns"`
	MTU  int      `json:"mtu"`
}

type simDevice struct {
	name   string
	eng    *mobile.Engine
	tr     *http.Transport
	client *http.Client
}

func (d *simDevice) stop() {
	if d.tr != nil {
		d.tr.CloseIdleConnections()
	}
	if d.eng != nil {
		d.eng.Stop()
	}
}

func main() {
	cfg, err := parseFlags(os.Args[1:], os.Getenv)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "loadgen:", err)
		os.Exit(2)
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, stop, cfg, log, os.Stdout, os.Stderr); err != nil {
		log.Error("loadgen failed", "err", err)
		os.Exit(1)
	}
}

func defaultStateDir(getenv func(string) string) string {
	if xdg := getenv("XDG_CACHE_HOME"); xdg != "" {
		return filepath.Join(xdg, "opensase-loadgen")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "opensase-loadgen"
	}
	return filepath.Join(home, ".cache", "opensase-loadgen")
}

func parseFlags(args []string, getenv func(string) string) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("loadgen", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	fs.StringVar(&cfg.controlURL, "control", getenv("OPENSASE_CONTROL_URL"), "Control Plane URL (required; default $OPENSASE_CONTROL_URL; may include #sha256= pin)")
	fs.StringVar(&cfg.keyFile, "key-file", "", "file containing the provisioning key (required; read once, never logged)")
	fs.StringVar(&cfg.stateDir, "state", defaultStateDir(getenv), "directory for simulated device state (mode 0700)")
	fs.IntVar(&cfg.devices, "devices", 50, "number of simulated devices")
	fs.DurationVar(&cfg.ramp, "ramp", 30*time.Second, "duration over which device starts are spread evenly")
	fs.DurationVar(&cfg.duration, "duration", 60*time.Second, "measurement duration after the ramp")
	fs.IntVar(&cfg.concurrency, "concurrency", 1, "concurrent requests per device")
	fs.StringVar(&cfg.target, "target", defaultTarget, "target URL to request through the tunnel")
	fs.StringVar(&cfg.hostHeader, "host", "", "TLS SNI and HTTP Host header override (defaults to example.com when targeting 198.51.100.10)")
	fs.Var(&cfg.caFiles, "ca-file", "extra PEM CA bundle trusted for the target (repeatable)")
	fs.StringVar(&cfg.mode, "mode", modeLatency, "workload mode: latency, download or upload")
	fs.Int64Var(&cfg.size, "size", defaultSize, "payload size in bytes for download and upload modes")
	fs.BoolVar(&cfg.jsonOut, "json", false, "print the final report as JSON")

	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if cfg.controlURL == "" {
		return config{}, errors.New("-control is required (or set OPENSASE_CONTROL_URL)")
	}
	if cfg.keyFile == "" {
		return config{}, errors.New("-key-file is required")
	}
	if cfg.stateDir == "" {
		return config{}, errors.New("-state must not be empty")
	}
	if cfg.devices < 1 {
		return config{}, errors.New("-devices must be >= 1")
	}
	if cfg.ramp < 0 {
		return config{}, errors.New("-ramp must be >= 0")
	}
	if cfg.duration <= 0 {
		return config{}, errors.New("-duration must be > 0")
	}
	if cfg.concurrency < 1 {
		return config{}, errors.New("-concurrency must be >= 1")
	}
	switch cfg.mode {
	case modeLatency, modeDownload, modeUpload:
	default:
		return config{}, fmt.Errorf("invalid -mode %q: must be latency, download or upload", cfg.mode)
	}
	if cfg.size < 1 {
		return config{}, errors.New("-size must be >= 1")
	}
	u, err := url.Parse(cfg.target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return config{}, fmt.Errorf("invalid -target %q: must be an http:// or https:// URL", cfg.target)
	}
	cfg.targetURL = u
	if cfg.hostHeader == "" && u.Hostname() == defaultOriginHost {
		cfg.hostHeader = defaultOriginSNI
	}
	return cfg, nil
}

func readProvisioningKey(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: -key-file is an operator-supplied flag
	if err != nil {
		return "", fmt.Errorf("read -key-file: %w", err)
	}
	key := strings.TrimSpace(string(b))
	clear(b)
	if key == "" {
		return "", errors.New("-key-file is empty")
	}
	return key, nil
}

func loadTLSConfig(caFiles []string, serverName string) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: serverName,
	}
	if len(caFiles) == 0 {
		return tlsCfg, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, path := range caFiles {
		pemBytes, err := os.ReadFile(path) //nolint:gosec // G304: -ca-file is an operator-supplied flag
		if err != nil {
			return nil, fmt.Errorf("read -ca-file %s: %w", path, err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no certificates found in -ca-file %s", path)
		}
	}
	tlsCfg.RootCAs = pool
	return tlsCfg, nil
}

func parseTunnelConfig(raw string) (addrs, dnsServers []netip.Addr, mtu int, err error) {
	var tc tunnelConfig
	if err := json.Unmarshal([]byte(raw), &tc); err != nil {
		return nil, nil, 0, fmt.Errorf("parse tunnel config: %w", err)
	}
	for _, s := range []string{tc.IPv4, tc.IPv6} {
		if s == "" {
			continue
		}
		a, err := parseIPOrPrefix(s)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("parse tunnel address %q: %w", s, err)
		}
		addrs = append(addrs, a)
	}
	if len(addrs) == 0 {
		return nil, nil, 0, errors.New("tunnel config has no addresses")
	}
	for _, s := range tc.DNS {
		if s == "" {
			continue
		}
		a, err := parseIPOrPrefix(s)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("parse DNS address %q: %w", s, err)
		}
		dnsServers = append(dnsServers, a)
	}
	mtu = tc.MTU
	if mtu <= 0 {
		mtu = 1280
	}
	return addrs, dnsServers, mtu, nil
}

func parseIPOrPrefix(s string) (netip.Addr, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Unmap(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, err
	}
	return a.Unmap(), nil
}

func buildRequestURL(base *url.URL, mode string, size int64) string {
	u := *base
	if mode == modeDownload {
		u.Path = strings.TrimRight(u.Path, "/") + "/bytes"
		q := u.Query()
		q.Set("n", strconv.FormatInt(size, 10))
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func startDevice(ctx context.Context, idx int, cfg config, key string, tlsCfg *tls.Config, col *collector) (*simDevice, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	devName := fmt.Sprintf("dev-%04d", idx+1)
	devDir := filepath.Join(cfg.stateDir, devName)
	plat := noopPlatform{errors: &col.engineErrors}

	eng, err := mobile.NewEngine(devDir, plat)
	if err != nil {
		return nil, fmt.Errorf("new engine: %w", err)
	}
	if !eng.IsEnrolled() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := eng.Enroll(cfg.controlURL, key, devName); err != nil {
			return nil, fmt.Errorf("enroll: %w", err)
		}
	}
	col.recordEnrolled()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	connectStart := time.Now()
	rawCfg, err := eng.TunnelConfig()
	if err != nil {
		return nil, fmt.Errorf("tunnel config: %w", err)
	}
	addrs, dnsServers, mtu, err := parseTunnelConfig(rawCfg)
	if err != nil {
		eng.Stop()
		return nil, err
	}
	tunDev, tnet, err := netstack.CreateNetTUN(addrs, dnsServers, mtu)
	if err != nil {
		eng.Stop()
		return nil, fmt.Errorf("create netstack TUN: %w", err)
	}
	if err := eng.StartDevice(tunDev, "ethernet"); err != nil {
		// StartDevice owns tunDev and closes it on failure.
		return nil, fmt.Errorf("start device: %w", err)
	}
	col.recordConnected(time.Since(connectStart))

	tr := &http.Transport{
		DialContext:         tnet.DialContext,
		TLSClientConfig:     tlsCfg.Clone(),
		MaxIdleConns:        cfg.concurrency,
		MaxIdleConnsPerHost: cfg.concurrency,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	return &simDevice{
		name:   devName,
		eng:    eng,
		tr:     tr,
		client: &http.Client{Transport: tr},
	}, nil
}

func runWorker(ctx context.Context, dev *simDevice, reqURL, hostHeader, mode string, size int64, col *collector, log *slog.Logger) {
	var latencies []time.Duration
	defer func() {
		col.addLatencies(latencies)
	}()

	for ctx.Err() == nil {
		reqCtx, cancel := context.WithTimeout(ctx, requestTimeout)
		var (
			req *http.Request
			err error
		)
		if mode == modeUpload {
			req, err = http.NewRequestWithContext(reqCtx, http.MethodPost, reqURL, io.LimitReader(zeroReader{}, size))
			if err == nil {
				req.ContentLength = size
				req.Header.Set("Content-Type", "application/octet-stream")
				req.GetBody = func() (io.ReadCloser, error) {
					return io.NopCloser(io.LimitReader(zeroReader{}, size)), nil
				}
			}
		} else {
			req, err = http.NewRequestWithContext(reqCtx, http.MethodGet, reqURL, nil)
		}
		if err != nil {
			cancel()
			if ctx.Err() != nil {
				return
			}
			col.recordRequestFailed()
			log.Error("build request failed", "device", dev.name, "mode", mode, "err", err)
			return
		}
		if hostHeader != "" {
			req.Host = hostHeader
		}

		start := time.Now()
		resp, err := dev.client.Do(req)
		if err != nil {
			cancel()
			if ctx.Err() != nil {
				return
			}
			col.recordRequestFailed()
			log.Error("request failed", "device", dev.name, "mode", mode, "err", err)
			backoff(ctx, retryBackoff)
			continue
		}

		n, copyErr := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		dur := time.Since(start)
		cancel()

		if copyErr != nil {
			if ctx.Err() != nil {
				return
			}
			col.recordRequestFailed()
			log.Error("read response failed", "device", dev.name, "mode", mode, "err", copyErr)
			backoff(ctx, retryBackoff)
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			col.recordRequestFailed()
			log.Error("unexpected status", "device", dev.name, "mode", mode, "status", resp.StatusCode)
			backoff(ctx, retryBackoff)
			continue
		}

		moved := n
		if mode == modeUpload {
			moved = size
		}
		col.recordRequestOK(moved)
		latencies = append(latencies, dur)
	}
}

func backoff(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func runProgress(ctx context.Context, col *collector, w io.Writer) {
	ticker := time.NewTicker(progressInterval)
	defer ticker.Stop()

	prevTime := time.Now()
	var prevBytes int64
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			snap := col.snapshotProgress()
			mbps := throughputMbps(snap.bytes-prevBytes, now.Sub(prevTime))
			prevBytes = snap.bytes
			prevTime = now
			fmt.Fprintf(w, "progress: connected=%d/%d requests=%d failed=%d throughput=%.2f Mbit/s\n",
				snap.connected, snap.requested, snap.reqOK, snap.reqFailed, mbps)
		}
	}
}

func run(ctx context.Context, stopSignals context.CancelFunc, cfg config, log *slog.Logger, stdout, stderr io.Writer) error {
	key, err := readProvisioningKey(cfg.keyFile)
	if err != nil {
		return err
	}
	tlsCfg, err := loadTLSConfig(cfg.caFiles, cfg.hostHeader)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	if err := os.Chmod(cfg.stateDir, 0o700); err != nil { //nolint:gosec // G302: a directory needs the x bit; 0700 is owner-only

		return fmt.Errorf("chmod state dir: %w", err)
	}

	reqURL := buildRequestURL(cfg.targetURL, cfg.mode, cfg.size)
	col := newCollector(cfg.devices)

	progressCtx, progressCancel := context.WithCancel(context.Background())
	var progressWG sync.WaitGroup
	progressWG.Add(1)
	go func() {
		defer progressWG.Done()
		runProgress(progressCtx, col, stderr)
	}()

	var (
		devMu     sync.Mutex
		stopping  bool
		devices   []*simDevice
		connectWG sync.WaitGroup
	)

	rampStart := time.Now()
	for i := 0; i < cfg.devices; i++ {
		if i > 0 && cfg.ramp > 0 {
			targetAt := rampStart.Add(time.Duration(float64(cfg.ramp) * float64(i) / float64(cfg.devices)))
			if wait := time.Until(targetAt); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
				case <-timer.C:
				}
			}
		}
		if ctx.Err() != nil {
			break
		}
		connectWG.Add(1)
		go func(idx int) {
			defer connectWG.Done()
			dev, err := startDevice(ctx, idx, cfg, key, tlsCfg, col)
			if err != nil {
				if ctx.Err() == nil || !errors.Is(err, ctx.Err()) {
					col.recordDeviceFailed()
					log.Error("device start failed", "device", fmt.Sprintf("dev-%04d", idx+1), "err", err)
				}
				return
			}
			devMu.Lock()
			if stopping {
				devMu.Unlock()
				dev.stop()
				return
			}
			devices = append(devices, dev)
			devMu.Unlock()
		}(i)
	}

	connectDone := make(chan struct{})
	go func() {
		connectWG.Wait()
		close(connectDone)
	}()
	select {
	case <-connectDone:
	case <-ctx.Done():
	}

	var measureDur time.Duration
	if ctx.Err() == nil {
		devMu.Lock()
		active := append([]*simDevice(nil), devices...)
		devMu.Unlock()

		if len(active) > 0 {
			measureStart := time.Now()
			measureCtx, measureCancel := context.WithTimeout(ctx, cfg.duration)
			var workWG sync.WaitGroup
			for _, dev := range active {
				for range cfg.concurrency {
					workWG.Add(1)
					go func(d *simDevice) {
						defer workWG.Done()
						runWorker(measureCtx, d, reqURL, cfg.hostHeader, cfg.mode, cfg.size, col, log)
					}(dev)
				}
			}
			workWG.Wait()
			measureCancel()
			measureDur = time.Since(measureStart)
		}
	}

	// Restore default signal handling so a second Ctrl+C exits immediately during cleanup.
	stopSignals()

	progressCancel()
	progressWG.Wait()

	devMu.Lock()
	stopping = true
	toStop := append([]*simDevice(nil), devices...)
	devMu.Unlock()

	var stopWG sync.WaitGroup
	for _, dev := range toStop {
		stopWG.Add(1)
		go func(d *simDevice) {
			defer stopWG.Done()
			d.stop()
		}(dev)
	}
	stopWG.Wait()

	rep := col.report(cfg.mode, reqURL, cfg.concurrency, measureDur)
	if cfg.jsonOut {
		b, err := FormatReportJSON(rep)
		if err != nil {
			return fmt.Errorf("encode JSON report: %w", err)
		}
		_, err = stdout.Write(b)
		return err
	}
	_, err = io.WriteString(stdout, FormatReportText(rep))
	return err
}
