// Package desktop runs the client engine as a desktop daemon with a local API for the
// desktop UI (issue #31, ADR-0032).
package desktop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/yuky2020/opensase/internal/clientnet"
	"github.com/yuky2020/opensase/internal/posture"
	"github.com/yuky2020/opensase/internal/selfupdate"
	"github.com/yuky2020/opensase/mobile"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/version"
)

const (
	maxRequestBodySize = 64 * 1024 // 64 KiB
	maxEventStreams    = 8
	eventRingCap       = 200
)

// Engine is the interface of mobile.Engine needed by the desktop daemon.
type Engine interface {
	IsEnrolled() bool
	Enroll(controlURL, provisioningKey, deviceName string) error
	Unenroll() error
	TunnelConfig() (string, error)
	StartDevice(dev tun.Device, networkType string) error
	Stop()
	Status() string
	RecentFlows(limit int) string
	Snapshot() string
	BypassHosts() []string
	KillSwitch() bool
	LocalNetworks() []netip.Prefix
	LocalNames() (suffixes []string, mdns bool)
	SetPosture(postureJSON string) error
	SetSocketMark(mark uint32)
	NetworkChanged(ctx context.Context)
	StartReauth(returnTo string) (string, error)
	CompleteReauth(code string) error
	Transport() string
	SetTransport(mode string) error
	ReportUpdate(statusJSON string) error
}

// NetworkManager abstracts TUN creation and network/route configuration.
type NetworkManager interface {
	CreateTUN(name string, mtu int) (tun.Device, error)
	Configure(ctx context.Context, dev tun.Device, c clientnet.Config, log *slog.Logger) (undo func(), err error)
	HoldKillSwitch(ctx context.Context, c clientnet.Config, log *slog.Logger) (release func(), err error)
	HoldForUpdate(ctx context.Context, dir string, c clientnet.Config, limit time.Duration, log *slog.Logger) error
	ReleaseUpdateHold(ctx context.Context, dir string) error
	ResolveBypass(ctx context.Context, hosts []string) []netip.Addr
	Gateways(ctx context.Context, tunName string) clientnet.Gateways
	WatchNetwork(ctx context.Context, changed func()) error
}

type defaultNetworkManager struct{}

func (defaultNetworkManager) CreateTUN(name string, mtu int) (tun.Device, error) {
	return clientnet.CreateTUN(name, mtu)
}

func (defaultNetworkManager) Configure(ctx context.Context, dev tun.Device, c clientnet.Config, log *slog.Logger) (undo func(), err error) {
	return clientnet.Configure(ctx, dev, c, log)
}

func (defaultNetworkManager) HoldKillSwitch(ctx context.Context, c clientnet.Config, log *slog.Logger) (func(), error) {
	return clientnet.HoldKillSwitch(ctx, c, log)
}

func (defaultNetworkManager) HoldForUpdate(ctx context.Context, dir string, c clientnet.Config, limit time.Duration, log *slog.Logger) error {
	return clientnet.HoldForUpdate(ctx, dir, c, limit, log)
}

func (defaultNetworkManager) ReleaseUpdateHold(ctx context.Context, dir string) error {
	return clientnet.ReleaseUpdateHold(ctx, dir)
}

func (defaultNetworkManager) ResolveBypass(ctx context.Context, hosts []string) []netip.Addr {
	return clientnet.ResolveBypass(ctx, hosts)
}

func (defaultNetworkManager) Gateways(ctx context.Context, tunName string) clientnet.Gateways {
	return clientnet.PhysicalGateways(ctx, tunName)
}

func (defaultNetworkManager) WatchNetwork(ctx context.Context, changed func()) error {
	return clientnet.WatchNetwork(ctx, changed)
}

// updateHoldLimit bounds how long the kill switch outlives this process during an update.
const updateHoldLimit = 2 * time.Minute

// Config defines daemon parameters.
type Config struct {
	StateDir       string
	SocketGroup    string
	TUNName        string
	NetworkType    string
	ControlURL     string
	Logger         *slog.Logger
	Engine         Engine           // optional, for tests
	NetworkManager NetworkManager   // optional, for tests
	Updater        Updater          // optional; nil when self-update is unsupported on this platform
	CurrentVersion string           // optional; defaults to version.Release()
	Now            func() time.Time // optional clock for tests
}

// Daemon manages the client engine and exposes a local HTTP API.
type Daemon struct {
	cfg            Config
	eng            Engine
	netMgr         NetworkManager
	log            *slog.Logger
	group          string
	tunName        string
	netType        string
	updater        Updater
	currentVersion string
	nowFn          func() time.Time

	connMu    sync.Mutex
	connected bool
	undo      func()
	dev       tun.Device
	netCfg    clientnet.Config   // applied with undo; re-applied when the snapshot changes it
	gateways  clientnet.Gateways // physical network that netCfg was installed for
	netBroken bool               // connected, but netCfg is not installed: see reinstall

	netSettle, netRetry time.Duration

	events *ringBuffer

	subMu       sync.Mutex
	subscribers map[chan Event]struct{}
	activeSubs  int

	updateMu           sync.Mutex
	updateRunning      bool
	activeUpdateVer    string
	updateCancel       context.CancelFunc
	updateDone         chan struct{}
	lastAutoVersion    string
	lastAutoDay        string
	lastFailVersion    string
	lastFailAt         time.Time
	reqState           updateRequestState // persisted in update-request.json (ADR-0065)
	installStartedAt   time.Time          // when the current detached installer started in this process
	installTimedOut    bool               // true once a detached installer stayed stuck for 15 minutes
	stuckInstallVer    string
	stuckInstallErr    string
	lastReportJSON     string
	lastReportedPhase  string
	updateStartupDone  bool
	updatePollInterval time.Duration
}

type daemonPlatform struct {
	d *Daemon
}

func (daemonPlatform) ConnectionOwnerUID(int, string, int, string, int) int { return -1 }
func (daemonPlatform) PackagesForUID(int) string                            { return "" }
func (daemonPlatform) Protect(fd int) bool {
	return clientnet.MarkSocket(fd, clientnet.MeshMark) == nil
}
func (p daemonPlatform) OnEvent(kind, payload string) {
	if p.d != nil {
		p.d.RecordEvent(kind, payload)
		if kind == "snapshot" {
			// Not inline: the engine may hold its locks while it delivers events.
			go p.d.reapplyNetwork()
		}
	}
}

// Device keys (ADR-0067): no security hardware here, so the core keeps the key in a file.

func (daemonPlatform) CreateDeviceKey(string, []byte) ([]byte, error) {
	return nil, errors.ErrUnsupported
}

func (daemonPlatform) SignWithDeviceKey(string, []byte) ([]byte, error) {
	return nil, errors.ErrUnsupported
}

func (daemonPlatform) DeleteDeviceKey(string) error { return nil }

// reapplyNetwork re-applies routes and kill switch when a new snapshot changes the local
// networks or the kill switch setting (ADR-0054). The tunnel and its session stay up, and so
// does the block outside the tunnel. If the new settings cannot be installed, the old ones are
// put back; if that fails too, the tunnel stops and the kill switch stays on until the user
// connects again or disconnects.
func (d *Daemon) reapplyNetwork() {
	d.connMu.Lock()
	defer d.connMu.Unlock()
	if !d.connected || d.undo == nil || d.netBroken {
		return
	}
	cfg := d.netCfg
	cfg.LocalNetworks = d.eng.LocalNetworks()
	cfg.LocalDomains, cfg.LocalMDNS = d.eng.LocalNames()
	cfg.KillSwitch = d.eng.KillSwitch()
	if !clientnet.NetworkSettingsChanged(d.netCfg, cfg) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	undo, err := clientnet.Reapply(ctx, d.netCfg, cfg, d.undo,
		func(ctx context.Context, c clientnet.Config) (func(), error) {
			return d.netMgr.Configure(ctx, d.dev, c, d.log)
		},
		func(ctx context.Context, c clientnet.Config) (func(), error) {
			return d.netMgr.HoldKillSwitch(ctx, c, d.log)
		})
	d.undo = undo
	if errors.Is(err, clientnet.ErrKeptOld) {
		d.log.Error("new network settings not applied; the previous ones stay active", "err", err)
		return
	}
	if err != nil {
		d.log.Error("re-applying network settings failed; tunnel stopped", "err", err, "trafficBlocked", undo != nil)
		d.eng.Stop()
		d.connected = false
		d.dev = nil
		return
	}
	d.netCfg = cfg
	d.log.Info("network settings re-applied", "localNetworks", len(cfg.LocalNetworks), "localDomains", len(cfg.LocalDomains), "mdns", cfg.LocalMDNS, "killSwitch", cfg.KillSwitch)
}

// NewDaemon initializes a new daemon instance.
func NewDaemon(cfg Config) (*Daemon, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.NetworkManager == nil {
		cfg.NetworkManager = defaultNetworkManager{}
	}
	if cfg.NetworkType == "" {
		cfg.NetworkType = "ethernet"
	}
	if cfg.TUNName == "" {
		cfg.TUNName = clientnet.DefaultTUNName()
	}

	curVer := cfg.CurrentVersion
	if curVer == "" {
		curVer = version.Release()
	}

	d := &Daemon{
		cfg:                cfg,
		netMgr:             cfg.NetworkManager,
		log:                cfg.Logger,
		group:              cfg.SocketGroup,
		tunName:            cfg.TUNName,
		netType:            cfg.NetworkType,
		updater:            cfg.Updater,
		currentVersion:     curVer,
		nowFn:              cfg.Now,
		events:             newRingBuffer(eventRingCap),
		subscribers:        make(map[chan Event]struct{}),
		netSettle:          netSettle,
		netRetry:           netRetry,
		updatePollInterval: defaultUpdatePollInterval,
	}

	if cfg.Engine != nil {
		d.eng = cfg.Engine
	} else {
		if cfg.StateDir == "" {
			return nil, errors.New("desktop: stateDir is required")
		}
		eng, err := mobile.NewEngine(cfg.StateDir, &daemonPlatform{d: d})
		if err != nil {
			return nil, fmt.Errorf("desktop: initialize engine: %w", err)
		}
		eng.SetLogHandler(d.log.Handler())
		d.eng = eng
		// A kill switch left by a daemon that crashed would keep the machine offline.
		if err := clientnet.CleanupKillSwitch(context.Background()); err != nil {
			d.log.Warn("leftover kill switch not removed", "err", err)
		}
	}

	d.reqState = loadUpdateRequestState(d.updateRequestPath(), d.now(), d.log)

	return d, nil
}

// Engine returns the underlying engine.
func (d *Daemon) Engine() Engine {
	return d.eng
}

// IsConnected reports whether the tunnel is currently active.
func (d *Daemon) IsConnected() bool {
	d.connMu.Lock()
	defer d.connMu.Unlock()
	return d.connected
}

func (d *Daemon) updatePosture() {
	p := posture.Collect()
	b, err := json.Marshal(p)
	if err != nil {
		d.log.Warn("marshal posture failed", "err", err)
		return
	}
	if err := d.eng.SetPosture(string(b)); err != nil {
		d.log.Warn("set posture failed", "err", err)
	}
}

// RecordEvent records an engine event in the ring buffer and dispatches to active event streams.
func (d *Daemon) RecordEvent(kind, payload string) {
	ev := Event{Kind: kind, Payload: payload}
	d.events.Add(ev)

	d.subMu.Lock()
	for ch := range d.subscribers {
		select {
		case ch <- ev:
		default:
			// Non-blocking write to avoid stalling daemon on slow SSE clients
		}
	}
	d.subMu.Unlock()
}

type tunnelConfigData struct {
	IPv4 string   `json:"ipv4"`
	IPv6 string   `json:"ipv6"`
	DNS  []string `json:"dns"`
	MTU  int      `json:"mtu"`
}

// Connect starts the tunnel interface and routing. It is idempotent.
func (d *Daemon) Connect(ctx context.Context) error {
	d.connMu.Lock()
	defer d.connMu.Unlock()

	if d.connected {
		return nil
	}

	if !d.eng.IsEnrolled() {
		return errors.New("not enrolled")
	}

	d.releaseHeld() // connecting needs the network, as it does without a held kill switch
	d.updatePosture()

	cfgJSON, err := d.eng.TunnelConfig()
	if err != nil {
		return fmt.Errorf("tunnel config: %w", err)
	}

	var tc tunnelConfigData
	if err := json.Unmarshal([]byte(cfgJSON), &tc); err != nil {
		return fmt.Errorf("parse tunnel config: %w", err)
	}

	dev, err := d.netMgr.CreateTUN(d.tunName, tc.MTU)
	if err != nil {
		return fmt.Errorf("create TUN: %w", err)
	}

	devName := d.tunName
	if name, err := dev.Name(); err == nil && name != "" {
		devName = name
	}

	if runtime.GOOS == "linux" {
		d.eng.SetSocketMark(clientnet.MeshMark) // mesh UDP socket passes the kill switch (ADR-0034)
	}
	if err := d.eng.StartDevice(dev, d.netType); err != nil {
		// dev is closed by StartDevice on error
		return fmt.Errorf("start engine device: %w", err)
	}

	var meshMark uint32
	if runtime.GOOS == "linux" {
		meshMark = clientnet.MeshMark
	}

	netCfg := clientnet.Config{
		Dev:        devName,
		IPv4:       tc.IPv4,
		IPv6:       tc.IPv6,
		MTU:        tc.MTU,
		DNS:        tc.DNS,
		KillSwitch: d.eng.KillSwitch(),
		MeshMark:   meshMark,
		// ADR-0054; the snapshot may still be the cached one, reapplyNetwork follows changes.
		LocalNetworks: d.eng.LocalNetworks(),
	}
	netCfg.LocalDomains, netCfg.LocalMDNS = d.eng.LocalNames() // ADR-0058

	// Addresses, not names: when the settings are installed again, the tunnel's resolver may not
	// answer and the kill switch blocks the others.
	for _, a := range d.netMgr.ResolveBypass(ctx, d.eng.BypassHosts()) {
		netCfg.Bypass = append(netCfg.Bypass, a.String())
	}
	gateways := d.netMgr.Gateways(ctx, devName)

	undo, err := d.netMgr.Configure(ctx, dev, netCfg, d.log)
	if err != nil {
		d.eng.Stop()
		return fmt.Errorf("configure network: %w", err)
	}

	d.undo = undo
	d.dev = dev
	d.netCfg = netCfg
	d.gateways, d.netBroken = gateways, false
	d.connected = true
	d.releaseUpdateHold(ctx)
	d.log.Info("tunnel connected", "dev", devName)
	return nil
}

// releaseHeld removes the kill switch that a failed reapplyNetwork left on. The caller holds
// connMu, and the tunnel is not connected.
func (d *Daemon) releaseHeld() {
	if d.undo != nil {
		d.undo()
		d.undo = nil
	}
}

func (d *Daemon) updateHoldDir() string {
	return filepath.Join(d.cfg.StateDir, "updates", "hold")
}

// releaseUpdateHold removes the kill switch that the previous version left during an update.
func (d *Daemon) releaseUpdateHold(ctx context.Context) {
	if err := d.netMgr.ReleaseUpdateHold(ctx, d.updateHoldDir()); err != nil {
		d.log.WarnContext(ctx, "kill switch of the update not removed; it ends by itself", "err", err)
	}
}

// Shutdown disconnects because the process ends. When an installer is replacing this version,
// the kill switch stays until the new one is connected, for updateHoldLimit at most (ADR-0065).
func (d *Daemon) Shutdown() error {
	d.connMu.Lock()
	defer d.connMu.Unlock()

	if d.connected && d.netCfg.KillSwitch && d.updater != nil && d.updater.State().Phase == selfupdate.PhaseInstalling {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := d.netMgr.HoldForUpdate(ctx, d.updateHoldDir(), d.netCfg, updateHoldLimit, d.log); err != nil {
			d.log.Warn("kill switch not held during the update", "err", err)
		}
	}
	return d.disconnectLocked()
}

// Disconnect stops the tunnel and undoes routing. It is idempotent.
func (d *Daemon) Disconnect() error {
	d.connMu.Lock()
	defer d.connMu.Unlock()
	d.releaseUpdateHold(context.Background())
	return d.disconnectLocked()
}

func (d *Daemon) disconnectLocked() error {
	if !d.connected {
		d.releaseHeld()
		return nil
	}

	if d.undo != nil {
		d.undo()
		d.undo = nil
	}

	d.eng.Stop()
	d.connected = false
	d.dev = nil
	d.log.Info("tunnel disconnected")
	return nil
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	b, _ := json.Marshal(map[string]string{"error": msg})
	_, _ = w.Write(b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func sanitizeError(err error, key string) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if key != "" && strings.Contains(s, key) {
		s = strings.ReplaceAll(s, key, "[REDACTED]")
	}
	return s
}

// Handler returns the HTTP handler for the daemon API.
func (d *Daemon) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /v1/status", d.handleStatus)
	mux.HandleFunc("POST /v1/connect", d.handleConnect)
	mux.HandleFunc("GET /v1/transport", d.handleTransport)
	mux.HandleFunc("POST /v1/transport", d.handleSetTransport)
	mux.HandleFunc("POST /v1/disconnect", d.handleDisconnect)
	mux.HandleFunc("POST /v1/enroll", d.handleEnroll)
	mux.HandleFunc("POST /v1/unenroll", d.handleUnenroll)
	mux.HandleFunc("POST /v1/reauth", d.handleReauth)
	mux.HandleFunc("POST /v1/reauth/complete", d.handleReauthComplete)
	mux.HandleFunc("GET /v1/flows", d.handleFlows)
	mux.HandleFunc("GET /v1/snapshot", d.handleSnapshot)
	mux.HandleFunc("GET /v1/events", d.handleEvents)
	mux.HandleFunc("GET /v1/update", d.handleUpdateStatus)
	mux.HandleFunc("POST /v1/update/install", d.handleUpdateInstall)

	// Wrap with access control and host header defense
	return hostHeaderMiddleware(d.peerAccessMiddleware(d.adminOpMiddleware(mux)))
}

type adminOpOverrideKey struct{}

// withAdminOpAllowed injects an allowAdminOp override into the context for testing.
func withAdminOpAllowed(ctx context.Context, allow bool) context.Context {
	return context.WithValue(ctx, adminOpOverrideKey{}, allow)
}

func (d *Daemon) adminOpMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimSuffix(r.URL.Path, "/")
		if (p == "/v1/enroll" || p == "/v1/unenroll") && r.Method == http.MethodPost {
			if !allowAdminOp(r.Context()) {
				writeJSONError(w, http.StatusForbidden, "forbidden: administrator privileges required")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func hostHeaderMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Host
		if h != "" {
			if host, _, err := net.SplitHostPort(h); err == nil {
				h = host
			}
			if h != "localhost" {
				writeJSONError(w, http.StatusForbidden, "forbidden: invalid host")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (d *Daemon) peerAccessMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := checkPeerAccess(r.Context(), d.group); err != nil {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (d *Daemon) handleStatus(w http.ResponseWriter, _ *http.Request) {
	stJSON := d.eng.Status()
	var stMap map[string]any
	if err := json.Unmarshal([]byte(stJSON), &stMap); err != nil {
		stMap = map[string]any{"raw": stJSON}
	}
	stMap["connected"] = d.IsConnected()
	writeJSON(w, http.StatusOK, stMap)
}

// handleTransport returns the transport preference (ADR-0056): {"mode":"auto"|"tcp"}.
func (d *Daemon) handleTransport(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"mode": d.eng.Transport()})
}

// handleSetTransport sets the transport preference: body {"mode":"auto"|"tcp"}.
func (d *Daemon) handleSetTransport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := d.eng.SetTransport(req.Mode); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"mode": d.eng.Transport()})
}

func (d *Daemon) handleConnect(w http.ResponseWriter, r *http.Request) {
	if err := d.Connect(r.Context()); err != nil {
		if strings.Contains(err.Error(), "not enrolled") {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"connected": true})
}

func (d *Daemon) handleDisconnect(w http.ResponseWriter, _ *http.Request) {
	if err := d.Disconnect(); err != nil { //nolint:contextcheck // must finish even if the request ends
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"connected": false})
}

type enrollRequest struct {
	ControlURL      string `json:"controlUrl"`
	ProvisioningKey string `json:"provisioningKey"`
	DeviceName      string `json:"deviceName"`
}

func (d *Daemon) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if d.IsConnected() {
		writeJSONError(w, http.StatusConflict, "cannot enroll while connected")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	var req enrollRequest
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.ControlURL == "" && d.cfg.ControlURL != "" {
		req.ControlURL = d.cfg.ControlURL
	}
	if req.ControlURL == "" || req.ProvisioningKey == "" || req.DeviceName == "" {
		writeJSONError(w, http.StatusBadRequest, "controlUrl, provisioningKey, and deviceName are required")
		return
	}

	d.updatePosture()

	if err := d.eng.Enroll(req.ControlURL, req.ProvisioningKey, req.DeviceName); err != nil {
		msg := sanitizeError(err, req.ProvisioningKey)
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"enrolled": true})
}

func (d *Daemon) handleUnenroll(w http.ResponseWriter, _ *http.Request) {
	_ = d.Disconnect() //nolint:contextcheck // must finish even if the request ends

	if err := d.eng.Unenroll(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enrolled": false})
}

type reauthRequest struct {
	ReturnTo string `json:"returnTo"`
}

type reauthCompleteRequest struct {
	Code string `json:"code"`
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return false
	}
	return true
}

func reauthErrorStatus(err error) int {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "not enrolled"), strings.Contains(msg, "http 400:"):
		return http.StatusBadRequest
	case strings.Contains(msg, "http 403:"):
		return http.StatusForbidden
	case strings.Contains(msg, "http 409:"):
		return http.StatusConflict
	case strings.Contains(msg, "http 429:"):
		return http.StatusTooManyRequests
	default:
		return http.StatusBadGateway
	}
}

func (d *Daemon) handleReauth(w http.ResponseWriter, r *http.Request) {
	var req reauthRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.ReturnTo) == "" {
		writeJSONError(w, http.StatusBadRequest, "returnTo is required")
		return
	}

	u, err := d.eng.StartReauth(req.ReturnTo)
	if err != nil {
		writeJSONError(w, reauthErrorStatus(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": u})
}

func (d *Daemon) handleReauthComplete(w http.ResponseWriter, r *http.Request) {
	var req reauthCompleteRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Code) == "" {
		writeJSONError(w, http.StatusBadRequest, "code is required")
		return
	}

	if err := d.eng.CompleteReauth(req.Code); err != nil {
		writeJSONError(w, reauthErrorStatus(err), err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleSnapshot returns the device's policy snapshot, so that the app can show the company
// rules; 204 when there is none yet.
func (d *Daemon) handleSnapshot(w http.ResponseWriter, _ *http.Request) {
	snap := d.eng.Snapshot()
	if snap == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, snap)
}

func (d *Daemon) handleFlows(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		parsed, err := strconv.Atoi(limitStr)
		if err != nil || parsed < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid limit parameter")
			return
		}
		limit = parsed
	}

	recsJSON := d.eng.RecentFlows(limit)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if recsJSON == "" {
		recsJSON = "[]"
	}
	_, _ = w.Write([]byte(recsJSON))
}

func formatSSE(kind, payload string) []byte {
	var b bytes.Buffer
	if kind != "" {
		fmt.Fprintf(&b, "event: %s\n", kind)
	}
	for _, line := range strings.Split(payload, "\n") {
		fmt.Fprintf(&b, "data: %s\n", line)
	}
	b.WriteString("\n")
	return b.Bytes()
}

func (d *Daemon) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming not supported")
		return
	}

	d.subMu.Lock()
	if d.activeSubs >= maxEventStreams {
		d.subMu.Unlock()
		writeJSONError(w, http.StatusTooManyRequests, "too many event streams")
		return
	}
	d.activeSubs++
	ch := make(chan Event, 64)
	d.subscribers[ch] = struct{}{}
	history := d.events.Snapshot()
	d.subMu.Unlock()

	defer func() {
		d.subMu.Lock()
		delete(d.subscribers, ch)
		d.activeSubs--
		d.subMu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	// Replay ring buffer
	for _, ev := range history {
		if _, err := w.Write(formatSSE(ev.Kind, ev.Payload)); err != nil {
			return
		}
	}
	flusher.Flush()

	// Stream new events
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if _, err := w.Write(formatSSE(ev.Kind, ev.Payload)); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// Serve starts the HTTP server on the provided listener until ctx is cancelled.
func (d *Daemon) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           d.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext:       connContextWithPeerCred,
	}

	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				d.updatePosture()
			}
		}
	}()

	go d.watchNetwork(ctx)

	if d.updater == nil {
		// Report once at start so the Control Plane knows this device cannot install updates (ADR-0065).
		d.reportUpdate(api.ClientUpdateStatus{Phase: api.UpdatePhaseIdle})
	} else {
		// Report any outcome from a previous install at start before running periodic checks (ADR-0065).
		d.reconcileUpdateStartup()
		go d.autoUpdateLoop(ctx)
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		d.cancelActiveUpdate()
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		d.cancelActiveUpdate()
		return err
	}
}
