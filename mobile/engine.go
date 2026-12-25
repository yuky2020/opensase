package mobile

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/yuky2020/opensase/internal/certreturn"
	"github.com/yuky2020/opensase/internal/tuninject"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/dnsfilter"
	"github.com/yuky2020/opensase/pkg/firewall"
	"github.com/yuky2020/opensase/pkg/netset"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Engine states reported by Status and "state" events.
const (
	StateStopped    = "stopped"
	StateConnecting = "connecting"
	StateConnected  = "connected"
	StateError      = "error"
)

// pendingSessionMaxAge bounds how long a session from TunnelConfig may wait for Start.
const pendingSessionMaxAge = 2 * time.Minute

// Tunnel liveness (review #5): with persistent keepalive, wireguard-go re-handshakes about
// every 2 minutes, so a last handshake older than 3 minutes means the tunnel is dead.
const (
	defaultLivenessTimeout  = 3 * time.Minute
	defaultLivenessInterval = 30 * time.Second
)

// Edge failover (issue #70). When nothing came through the tunnel for probeIdle, the client
// asks the Edge whether its session is still live, every probeInterval. A missing session
// (Edge restarted) means a new session at once; probeFailures unanswered probes mean the
// Edge is down and the client moves to the next Edge. Together this keeps the failover
// under 30 seconds. On a backup Edge, the client returns to the first Edge of the list after
// failbackAfter of stable service.
const (
	defaultProbeInterval = 10 * time.Second
	defaultProbeIdle     = 10 * time.Second
	defaultProbeTimeout  = 4 * time.Second
	defaultFailbackAfter = 5 * time.Minute
	probeFailures        = 2
	// probeRetry is the delay before re-probing after a failed probe, and sessionTick the
	// longest sleep of the session loop: together they keep detection of a dead Edge within
	// the 30 s failover target (issue #70) without probing a healthy idle Edge more often.
	probeRetry  = 2 * time.Second
	sessionTick = 5 * time.Second

	defaultExperienceInterval     = 60 * time.Second
	defaultExperienceProbeTimeout = 2 * time.Second
)

// Engine is the Client core. See mobile/api.go for the method contract.
type Engine struct {
	stateDir string
	platform Platform
	keys     keyStore // hardware for the device key; nil if platform has none
	protect  protectFunc
	hosts    *hostCache
	log      *slog.Logger

	opMu    sync.Mutex // serialises Enroll/Unenroll/TunnelConfig/Start/Stop
	en      atomic.Pointer[identity]
	running atomic.Pointer[runState]
	lastFW  atomic.Pointer[firewall.FilteringTUN]
	lastDNS atomic.Pointer[dnsfilter.Interceptor]
	network atomic.Pointer[policy.NetworkType]
	pending *session // from TunnelConfig, consumed by Start; guarded by opMu
	pendAt  time.Time

	snapMu      sync.RWMutex
	snap        *policy.Snapshot
	snapPayload []byte
	compiled    *policy.Compiled

	statusMu sync.Mutex
	state    string
	lastErr  string

	renewMu sync.Mutex // serialises certificate renewals

	postureMu sync.RWMutex
	posture   *api.Posture

	updateMu     sync.Mutex
	updateStatus *api.ClientUpdateStatus
	updateSeq    uint64

	updateDownloading atomic.Bool

	meshBypass   atomic.Pointer[meshBypassFunc]
	localAddrs   atomic.Pointer[[]netip.Addr]
	socketMark   atomic.Uint32 // SO_MARK for sockets the platform cannot protect (Linux); 0 = none
	transportTCP atomic.Bool   // "always TCP 443" (SetTransport, ADR-0056)

	// enrollHook edits the enrolment request before it is sent (SetEnrollRequestHook).
	enrollHook atomic.Pointer[func(*api.EnrollRequest)]
	// edgeTap takes packets from the Edge out of the data path (SetEdgeTap).
	edgeTap atomic.Pointer[func(pkt []byte) bool]

	// Options for tests and the headless Linux client.
	flowInterval           time.Duration
	pollWait               int // seconds
	statsInterval          time.Duration
	livenessTimeout        time.Duration
	livenessInterval       time.Duration
	renewRetryMin          time.Duration
	probeInterval          time.Duration
	probeIdle              time.Duration
	probeTimeout           time.Duration
	failbackAfter          time.Duration
	experienceInterval     time.Duration
	experienceProbeTimeout time.Duration
	postureInterval        time.Duration
	postureDelay           time.Duration
	edgesRefresh           time.Duration
	edgesMinGap            time.Duration
	edgesJitter            time.Duration
	updateRetryMin         time.Duration
	updateRetryMax         time.Duration

	// Test overrides for DownloadUpdate; empty or nil means the default.
	updateVersion  string
	updateHTTP     *http.Client
	updateVerifier func(sums, bundle []byte, version string) error
}

type meshBypassFunc = func(addr netip.Addr, add bool) error

// identity is the enrolled device plus its Control Plane client. Every cp connection must
// prove spiffe://opensase/controlplane; tr is swapped when the certificate is renewed.
type identity struct {
	*enrollment
	cp         *http.Client
	tr         *swapTransport
	keys       atomic.Pointer[map[string]ed25519.PublicKey] // snapshot keys; refreshed from /v1/pki/ca
	edges      atomic.Pointer[[]api.EdgeInfo]               // refreshed, ordered Edge list (issue #71); nil: resp.Edges
	update     atomic.Pointer[api.ClientUpdate]             // recommended client release from /v1/edges (ADR-0043)
	refusal    atomic.Pointer[returnRefusal]                // why no new certificate for an expired one (ADR-0074)
	meshBypass *atomic.Pointer[meshBypassFunc]              // points to Engine.meshBypass
	localAddrs *atomic.Pointer[[]netip.Addr]                // points to Engine.localAddrs
	socketMark *atomic.Uint32                               // points to Engine.socketMark
}

// NewEngine opens (or creates) stateDir and loads any previous enrollment and snapshot.
func NewEngine(stateDir string, platform Platform) (*Engine, error) {
	if stateDir == "" {
		return nil, errors.New("mobile: stateDir is required")
	}
	if err := os.MkdirAll(stateDir, stateDirMode); err != nil {
		return nil, err
	}
	if err := restrictPath(stateDir, true); err != nil {
		return nil, err
	}
	e := &Engine{
		stateDir:      stateDir,
		platform:      platform,
		state:         StateStopped,
		flowInterval:  15 * time.Second,
		pollWait:      30,
		statsInterval: 5 * time.Second,

		livenessTimeout:        defaultLivenessTimeout,
		livenessInterval:       defaultLivenessInterval,
		renewRetryMin:          defaultMinRenewRetry,
		probeInterval:          defaultProbeInterval,
		probeIdle:              defaultProbeIdle,
		probeTimeout:           defaultProbeTimeout,
		failbackAfter:          defaultFailbackAfter,
		experienceInterval:     defaultExperienceInterval,
		experienceProbeTimeout: defaultExperienceProbeTimeout,
		postureInterval:        defaultPostureInterval,
		postureDelay:           defaultPostureDelay,
		edgesRefresh:           defaultEdgesRefresh,
		edgesMinGap:            defaultEdgesMinGap,
		edgesJitter:            defaultEdgesJitter,
		updateRetryMin:         defaultUpdateRetryFloor,
		updateRetryMax:         defaultUpdateRetryCap,
	}
	if platform != nil {
		e.protect = platform.Protect
		e.keys, _ = platform.(keyStore)
	}
	e.hosts = newHostCache(e.protect)
	e.log = slog.New(&eventHandler{emit: e.emitRaw, level: slog.LevelInfo})
	nt := policy.NetworkUnknown
	e.network.Store(&nt)

	en, err := loadEnrollment(stateDir, e.keys)
	switch {
	case err == nil:
		e.setIdentity(en)
		if err := e.loadCachedSnapshot(); err != nil {
			e.log.Warn("cached snapshot rejected", "err", err)
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, err
	}
	e.loadTransport()
	return e, nil
}

// SetLogHandler sends engine logs to h as well as to Platform.OnEvent("log"). Go-only
// (not exported by gomobile); used by cmd/opensase-client.
func (e *Engine) SetLogHandler(h slog.Handler) {
	e.log = slog.New(&eventHandler{emit: e.emitRaw, next: h, level: slog.LevelInfo})
}

// SetMeshBypassHook sets the function the mesh manager calls before it uses a public
// candidate (add=true) and after it stops using it (add=false). nil clears it. Go-only
// (not exported by gomobile).
func (e *Engine) SetMeshBypassHook(fn func(addr netip.Addr, add bool) error) {
	if fn == nil {
		e.meshBypass.Store(nil)
		return
	}
	e.meshBypass.Store(&fn)
}

func (e *Engine) setIdentity(en *enrollment) {
	if en == nil {
		e.en.Store(nil)
		return
	}
	tr := &swapTransport{}
	tr.swap(pqTransport(mtlsConfig(en, pki.ServerControlPlane, ""), e.protect, e.hosts, true))
	id := &identity{
		enrollment: en,
		cp:         &http.Client{Transport: tr},
		tr:         tr,
		meshBypass: &e.meshBypass,
		localAddrs: &e.localAddrs,
		socketMark: &e.socketMark,
	}
	keys := snapshotKeys(en.resp.SnapshotKeys)
	id.keys.Store(&keys)
	e.loadEdges(id)
	e.en.Store(id)
}

// IsEnrolled reports whether the device has an identity.
func (e *Engine) IsEnrolled() bool { return e.en.Load() != nil }

func platformName() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "android", "linux", "windows", "ios":
		return runtime.GOOS
	}
	return "linux"
}

// Enroll generates the device key and CSR, calls POST /v1/enroll and stores the identity.
func (e *Engine) Enroll(controlURL, provisioningKey, deviceName string) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if e.IsEnrolled() {
		return errors.New("mobile: already enrolled")
	}
	u, err := url.Parse(controlURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("mobile: control URL must be https://host[:port]")
	}
	bootstrapPEM, err := readStateFile(e.stateDir, fileBootstrapCA)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tlsCfg, err := bootstrapTLS(u, bootstrapPEM)
	if err != nil {
		return err
	}
	u.Fragment, u.RawFragment = "", "" // a #sha256= pin is only used for the bootstrap
	base := strings.TrimRight(u.String(), "/")

	client := &http.Client{Transport: pqTransport(tlsCfg, e.protect, e.hosts, false), Timeout: 30 * time.Second}
	defer client.CloseIdleConnections()
	// Attesting a key can make the phone fetch attestation certificates first.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	key, att, err := e.newDeviceKey(nil, func() ([]byte, error) {
		return attestationChallenge(ctx, client, base+"/v1/enroll/challenge", &api.AttestationChallengeRequest{ProvisioningKey: provisioningKey})
	})
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: deviceName},
	}, key)
	if err != nil {
		return err
	}
	req := api.EnrollRequest{
		ProvisioningKey: provisioningKey,
		DeviceName:      deviceName,
		Platform:        platformName(),
		CSRPEM:          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		Posture:         e.getPosture(),
		Attestation:     att,
	}
	if h := e.enrollHook.Load(); h != nil {
		(*h)(&req)
	}
	var resp api.EnrollResponse
	if _, err := doJSON(ctx, client, http.MethodPost, base+"/v1/enroll", nil, &req, &resp); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	if err := checkEnrollResponse(&resp, key); err != nil {
		return err
	}
	if resp.ControlURL == "" {
		resp.ControlURL = base
	}
	if err := saveEnrollment(e.stateDir, key, &resp); err != nil {
		return err
	}
	en, err := loadEnrollment(e.stateDir, e.keys)
	if err != nil {
		return err
	}
	e.setIdentity(en)
	id := e.en.Load()
	e.log.Info("enrolled", "tenant", resp.TenantID, "device", resp.DeviceID, "edges", len(resp.Edges))
	// Fetch, verify and persist the first snapshot now, so the policy screens are filled
	// before the first connect. Best effort: the snapshot loop retries after Start.
	sctx, scancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer scancel()
	if err := e.pollSnapshot(sctx, id, 0); err != nil {
		e.log.Warn("initial snapshot fetch failed", "err", err)
	}
	return nil
}

// checkEnrollResponse verifies that the issued certificate is for our key and chains to
// the returned CA, and that the response is usable.
func checkEnrollResponse(r *api.EnrollResponse, key crypto.Signer) error {
	blk, _ := pem.Decode([]byte(r.CertificatePEM))
	if blk == nil {
		return errors.New("enroll: no certificate in response")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return fmt.Errorf("enroll: certificate: %w", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(key.Public()) {
		return errors.New("enroll: certificate is not for the device key")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(r.CAPEM)) {
		return errors.New("enroll: no CA in response")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("enroll: certificate does not chain to the tenant CA: %w", err)
	}
	if r.DeviceID == "" || r.TenantID == "" {
		return errors.New("enroll: response without device or tenant id")
	}
	if len(r.Edges) == 0 {
		return errors.New("enroll: no Edge in response")
	}
	if len(snapshotKeys(r.SnapshotKeys)) == 0 {
		return errors.New("enroll: no usable snapshot signing key")
	}
	return nil
}

// Unenroll stops the engine and deletes the identity and cached policy.
func (e *Engine) Unenroll() error {
	e.Stop()
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if id := e.en.Load(); id != nil {
		id.cp.CloseIdleConnections()
	}
	e.setIdentity(nil)
	e.snapMu.Lock()
	e.snap, e.snapPayload, e.compiled = nil, nil, nil
	e.snapMu.Unlock()
	err := removeState(e.stateDir)
	e.deleteHardwareKeys()
	return err
}

// SetNetworkType updates the network used by per-app, per-network rules.
func (e *Engine) SetNetworkType(networkType string) {
	nt := parseNetwork(networkType)
	e.network.Store(&nt)
	if rs := e.running.Load(); rs != nil {
		rs.fw.SetNetwork(nt)
		rs.notifyTransport() // a new network: try UDP first again
	}
}

// NetworkChanged tells a running tunnel that the machine moved to another network: the sockets
// are opened again without the old source address, and UDP is tried first. Go-only (not
// exported by gomobile): the Android app uses SetNetworkType.
func (e *Engine) NetworkChanged(ctx context.Context) {
	rs := e.running.Load()
	if rs == nil {
		return
	}
	if err := rs.dev.BindUpdate(); err != nil {
		e.log.WarnContext(ctx, "reopen the tunnel sockets", "err", err)
	}
	rs.id.cp.CloseIdleConnections()
	rs.notifyTransport()
	rs.dev.SendKeepalivesToPeersWithCurrentKeypair()
}

func parseNetwork(s string) policy.NetworkType {
	switch nt := policy.NetworkType(strings.ToLower(s)); nt {
	case policy.NetworkWiFi, policy.NetworkCellular, policy.NetworkRoaming, policy.NetworkEthernet:
		return nt
	}
	return policy.NetworkUnknown
}

const maxLocalAddrs = 32

// SetLocalAddrs sets the IP addresses of the active physical network, encoded as a JSON
// array of IP strings (used on Android 11+ where net.InterfaceAddrs is restricted).
// Invalid entries are ignored; at most 32 are kept; an empty array clears the stored
// addresses. A change wakes a running mesh manager to report candidates promptly.
func (e *Engine) SetLocalAddrs(addrsJSON string) error {
	var raw []string
	if err := json.Unmarshal([]byte(addrsJSON), &raw); err != nil {
		return fmt.Errorf("mobile: set local addrs: invalid JSON: %w", err)
	}
	var addrs []netip.Addr
	for _, s := range raw {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		addrs = append(addrs, addr.Unmap())
		if len(addrs) >= maxLocalAddrs {
			break
		}
	}
	var next *[]netip.Addr
	if len(addrs) > 0 {
		next = &addrs
	}
	prev := e.localAddrs.Swap(next)
	var prevAddrs []netip.Addr
	if prev != nil {
		prevAddrs = *prev
	}
	if !slices.Equal(prevAddrs, addrs) {
		if rs := e.running.Load(); rs != nil && rs.meshRouter != nil {
			rs.meshRouter.notifyLocalAddrs()
		}
	}
	return nil
}

// SetSocketMark sets the firewall mark for the mesh WireGuard socket (Go-only; the Linux
// daemon and headless client pass clientnet.MeshMark, which the kill switch and policy
// routing accept). Call it before the tunnel starts.
func (e *Engine) SetSocketMark(mark uint32) { e.socketMark.Store(mark) }

func (e *Engine) getLocalAddrs() []netip.Addr {
	if p := e.localAddrs.Load(); p != nil {
		return *p
	}
	return nil
}

// tunnelConfigJSON is the TunnelConfig result.
type tunnelConfigJSON struct {
	IPv4   string   `json:"ipv4"`
	IPv6   string   `json:"ipv6"`
	DNS    []string `json:"dns"`
	MTU    int      `json:"mtu"`
	Routes []string `json:"routes"` // ADR-0054: TunnelRoutes at this moment
}

func (e *Engine) tunnelConfig(s *session) string {
	mtu := s.resp.MTU
	if mtu <= 0 {
		mtu = 1280
	}
	dns := s.resp.DNSServers
	if dns == nil {
		dns = []string{}
	}
	b, _ := json.Marshal(tunnelConfigJSON{IPv4: s.resp.TunnelIPv4, IPv6: s.resp.TunnelIPv6, DNS: dns, MTU: mtu, Routes: e.tunnelRoutes()})
	return string(b)
}

// TunnelConfig performs session setup with the Edge and returns the interface config.
func (e *Engine) TunnelConfig() (string, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if rs := e.running.Load(); rs != nil {
		rs.sessMu.Lock()
		defer rs.sessMu.Unlock()
		return e.tunnelConfig(rs.sess), nil
	}
	id := e.en.Load()
	if id == nil {
		return "", errors.New("mobile: not enrolled")
	}
	e.setState(StateConnecting, "")
	s, err := e.firstSession(context.Background(), id)
	if err != nil {
		e.setState(StateError, err.Error())
		return "", err
	}
	if e.pending != nil {
		e.pending.wipe()
	}
	e.pending, e.pendAt = s, time.Now()
	return e.tunnelConfig(s), nil
}

// newSession tries each Edge in order. avoid (an Edge ID, or "") is tried last: it is the
// Edge that just stopped answering (issue #70).
func (e *Engine) newSession(ctx context.Context, id *identity, avoid string) (*session, error) {
	list := id.edgeList()
	edges := make([]api.EdgeInfo, 0, len(list))
	var last []api.EdgeInfo
	for _, ed := range list {
		if ed.ID == avoid {
			last = append(last, ed)
			continue
		}
		edges = append(edges, ed)
	}
	edges = append(edges, last...)
	var errs []error
	for _, edge := range edges {
		s, err := e.setupSession(ctx, id.enrollment, edge, nil)
		if err == nil {
			e.log.Info("session established", "edge", edge.ID, "epoch", s.resp.Epoch, "kex", s.kex)
			return s, nil
		}
		e.log.Warn("session setup failed", "edge", edge.ID, "err", err)
		errs = append(errs, fmt.Errorf("%s: %w", edge.ID, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// Start takes ownership of tunFd and starts the tunnel.
func (e *Engine) Start(tunFd int, networkType string) error {
	dev, err := openTUN(tunFd)
	if err != nil {
		return fmt.Errorf("mobile: open TUN: %w", err)
	}
	if err := e.StartDevice(dev, networkType); err != nil {
		return err
	}
	return nil
}

// runState is one running tunnel.
type runState struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	dev    *device.Device
	fw     *firewall.FilteringTUN
	dns    *dnsfilter.Interceptor
	id     *identity

	sessMu        sync.Mutex
	sess          *session
	started       time.Time
	sessSince     time.Time    // when sess was fully configured (liveness grace period)
	probeClient   *http.Client // keeps the session probe connection (issue #70)
	probeEdge     string       // Edge of probeClient
	failbackTried time.Time

	pendingFlows []api.FlowRecord // owned by the flow loop
	stale        atomic.Bool
	returned     atomic.Bool // a new certificate after an expired one: try a session now

	expMu          sync.Mutex
	pendingSamples []api.ExperienceSample

	postureNotify chan struct{}
	edgesNotify   chan struct{}
	updateNotify  chan struct{}

	meshTUN    *meshTUN
	edgeInject *tuninject.Device // nil without SetEdgeTap
	meshRouter *swapMeshRouter
	meshNotify chan struct{}

	tb              *transportBind // UDP or TCP 443 to the Edge (ADR-0056)
	transportNotify chan struct{}  // network or preference changed
}

func (rs *runState) notifyMesh() {
	if rs.meshNotify == nil {
		return
	}
	select {
	case rs.meshNotify <- struct{}{}:
	default:
	}
}

const (
	maxPendingSamples = 60
	maxSampleBatch    = 60
)

func (rs *runState) addExperienceSample(s api.ExperienceSample) {
	rs.expMu.Lock()
	defer rs.expMu.Unlock()
	if len(rs.pendingSamples) >= maxPendingSamples {
		rs.pendingSamples = append(rs.pendingSamples[len(rs.pendingSamples)-maxPendingSamples+1:], s)
	} else {
		rs.pendingSamples = append(rs.pendingSamples, s)
	}
}

func (rs *runState) takeSamples(n int) []api.ExperienceSample {
	rs.expMu.Lock()
	defer rs.expMu.Unlock()
	count := min(len(rs.pendingSamples), n)
	if count == 0 {
		return nil
	}
	out := make([]api.ExperienceSample, count)
	copy(out, rs.pendingSamples[:count])
	return out
}

func (rs *runState) clearSamples(n int) {
	rs.expMu.Lock()
	defer rs.expMu.Unlock()
	if n >= len(rs.pendingSamples) {
		rs.pendingSamples = nil
		return
	}
	rs.pendingSamples = rs.pendingSamples[n:]
}

// StartDevice is Start with any tun.Device (Go-only: tests and the headless Linux client).
// It takes ownership of dev and closes it on failure.
func (e *Engine) StartDevice(dev tun.Device, networkType string) (err error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	defer func() {
		if err != nil {
			e.setState(StateError, err.Error())
		}
	}()
	if e.running.Load() != nil {
		dev.Close()
		return errors.New("mobile: already started")
	}
	id := e.en.Load()
	if id == nil {
		dev.Close()
		return errors.New("mobile: not enrolled")
	}
	e.SetNetworkType(networkType)
	e.setState(StateConnecting, "")

	ctx, cancel := context.WithCancel(context.Background())
	sess := e.pending
	e.pending = nil
	if sess != nil && time.Since(e.pendAt) > pendingSessionMaxAge {
		sess.wipe()
		sess = nil
	}
	if sess == nil {
		sess, err = e.firstSession(ctx, id)
		if err != nil {
			cancel()
			dev.Close()
			return err
		}
	}

	now := time.Now()
	rs := &runState{
		ctx:           ctx,
		cancel:        cancel,
		id:            id,
		sess:          sess,
		started:       now,
		sessSince:     now,
		postureNotify: make(chan struct{}, 1),
		edgesNotify:   make(chan struct{}, 1),
		updateNotify:  make(chan struct{}, 1),
		meshNotify:    make(chan struct{}, 1),

		transportNotify: make(chan struct{}, 1),
	}
	rs.dns = dnsfilter.New(dnsfilter.Config{})
	var dnsServers []netip.Addr
	for _, s := range sess.resp.DNSServers {
		if a, perr := netip.ParseAddr(s); perr == nil {
			dnsServers = append(dnsServers, a)
		}
	}
	var resolver firewall.UIDResolver
	if e.platform != nil {
		resolver = firewall.NewCachingResolver(platformResolver{e.platform}, time.Minute, 4096)
	}
	rs.fw, err = firewall.New(firewall.Config{
		Inner:      dev,
		Resolver:   resolver,
		Decider:    cloudDecider{e: e, id: id},
		DNS:        rs.dns,
		DNSServers: dnsServers,
		DeviceID:   id.resp.DeviceID,
		OnEvent:    e.emitRaw,
		Logger:     e.log.With("component", "firewall"),
	})
	if err != nil {
		cancel()
		dev.Close()
		sess.wipe()
		return err
	}
	rs.fw.SetNetwork(*e.network.Load())
	e.snapMu.RLock()
	if e.compiled != nil {
		rs.fw.SetPolicy(e.compiled, e.snap.Firewall.DefaultAction)
	}
	e.snapMu.RUnlock()

	mtu := sess.resp.MTU
	if mtu <= 0 {
		if m, merr := rs.fw.MTU(); merr == nil && m > 0 {
			mtu = m
		} else {
			mtu = 1280
		}
	}
	rs.meshTUN = newMeshTUN(rs.fw, mtu)
	rs.meshRouter = &swapMeshRouter{}
	edgeDevTUN := &edgeTUN{fw: rs.fw, router: rs.meshRouter, mesh: rs.meshTUN}

	wgLog := e.log.With("component", "wireguard")
	rs.tb = newTransportBind(newProtectedBind(e.protect, wgLog), func(ctx context.Context) (net.Conn, error) {
		return e.dialTunnel(ctx, rs)
	}, wgLog)
	if e.transportTCP.Load() {
		rs.tb.SetMode(modeTCP)
	}
	var wgTUN tun.Device = edgeDevTUN
	if tap := e.edgeTap.Load(); tap != nil {
		rs.edgeInject = tuninject.New(edgeDevTUN, *tap)
		wgTUN = rs.edgeInject
	}
	rs.dev = device.NewDevice(wgTUN, rs.tb, &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   func(format string, args ...any) { wgLog.Warn(fmt.Sprintf(format, args...)) },
	})
	cfg := uapiFull(sess, e.socketMark.Load())
	err = rs.dev.IpcSetOperation(bytes.NewReader(cfg))
	clear(cfg)
	if err == nil {
		err = rs.dev.Up()
	}
	if err != nil {
		cancel()
		_ = rs.meshTUN.Close()
		rs.dev.Close() // closes the bind and edgeDevTUN -> rs.fw, which closes dev
		sess.wipe()
		return fmt.Errorf("mobile: configure WireGuard: %w", err)
	}
	e.running.Store(rs)
	e.lastFW.Store(rs.fw)
	e.lastDNS.Store(rs.dns)

	rs.wg.Add(11)
	go e.transportLoop(rs)
	go e.edgesLoop(rs)
	go e.snapshotLoop(rs)
	go e.flowLoop(rs)
	go e.sessionLoop(rs)
	go e.statsLoop(rs)
	go e.renewLoop(rs)
	go e.experienceLoop(rs)
	go e.postureLoop(rs)
	go e.updateStatusLoop(rs)
	go e.meshLoop(rs)
	e.setState(StateConnected, "")
	e.log.Info("tunnel started", "edge", sess.edge.ID, "network", string(*e.network.Load()))
	return nil
}

// Stop stops the tunnel, uploads the remaining flow records and wipes session keys.
func (e *Engine) Stop() {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if e.pending != nil {
		e.pending.wipe()
		e.pending = nil
	}
	rs := e.running.Swap(nil)
	if rs == nil {
		return
	}
	rs.cancel()
	rs.wg.Wait()
	if rs.meshTUN != nil {
		_ = rs.meshTUN.Close()
	}
	rs.dev.Close()
	rs.fw.Flush()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	if err := e.uploadFlows(ctx, rs); err != nil {
		e.log.Debug("final flow upload failed", "err", err)
	}
	cancel()
	rs.sessMu.Lock()
	rs.closeProbeLocked()
	rs.sess.wipe()
	rs.sessMu.Unlock()
	e.setState(StateStopped, "")
	e.log.Info("tunnel stopped")
}

// Snapshot returns the current snapshot JSON (the signed payload) or "".
func (e *Engine) Snapshot() string {
	e.snapMu.RLock()
	defer e.snapMu.RUnlock()
	return string(e.snapPayload)
}

// PostureFailing returns the JSON of the current snapshot's PostureFailing ("[]" when none or no snapshot).
func (e *Engine) PostureFailing() string {
	e.snapMu.RLock()
	defer e.snapMu.RUnlock()
	if e.snap == nil || len(e.snap.PostureFailing) == 0 {
		return "[]"
	}
	b, err := json.Marshal(e.snap.PostureFailing)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// StartReauth asks the Control Plane for a step-up re-authentication URL
// (POST /v1/device/reauth, ADR-0048). returnTo is a loopback http URL or opensase://reauth.
// The browser comes back with ?result=ok&code=..., and the code goes to CompleteReauth. An older
// Control Plane sends no code: the sign-in is then complete. If the certificate has expired, the
// sign-in lets the device return.
func (e *Engine) StartReauth(returnTo string) (string, error) {
	id := e.en.Load()
	if id == nil {
		return "", errors.New("mobile: not enrolled")
	}
	if strings.TrimSpace(returnTo) == "" {
		return "", errors.New("mobile: start reauth: returnTo is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var resp api.ReauthResponse
	leaf := id.leaf()
	expired := certExpired(id.enrollment, time.Now())
	if !expired {
		req := api.ReauthRequest{ReturnTo: returnTo, Code: true}
		u := joinURL(id.resp.ControlURL, "/v1/device/reauth")
		_, err := doJSON(ctx, id.cp, http.MethodPost, u, nil, &req, &resp)
		var he *httpError
		if errors.As(err, &he) && he.Status == http.StatusBadRequest && strings.Contains(he.Body, "unknown field") {
			req.Code = false // an older Control Plane completes the sign-in in the browser
			_, err = doJSON(ctx, id.cp, http.MethodPost, u, nil, &req, &resp)
		}
		if expired = certreturn.IsExpired(err); err != nil && !expired {
			return "", fmt.Errorf("mobile: start reauth: %w", err)
		}
	}
	if expired {
		var err error
		if resp.URL, err = e.startReturnSignIn(ctx, id, leaf, returnTo); err != nil {
			return "", fmt.Errorf("mobile: start reauth: %w", err)
		}
	}
	if resp.URL == "" {
		return "", errors.New("mobile: start reauth: empty url in response")
	}
	return resp.URL, nil
}

// SetUserRules replaces the user's policy layer (api.UserRules JSON) via PUT /v1/self/rules.
func (e *Engine) SetUserRules(js string) error {
	var ur api.UserRules
	dec := json.NewDecoder(strings.NewReader(js))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ur); err != nil {
		return fmt.Errorf("mobile: user rules: %w", err)
	}
	return e.putUserRules(&ur)
}

func (e *Engine) putUserRules(ur *api.UserRules) error {
	id := e.en.Load()
	if id == nil {
		return errors.New("mobile: not enrolled")
	}
	for i := range ur.Rules {
		switch ur.Rules[i].Source {
		case "":
			ur.Rules[i].Source = policy.SourceUser
		case policy.SourceUser:
		default:
			return fmt.Errorf("mobile: rule %q: user rules must have source %q", ur.Rules[i].ID, policy.SourceUser)
		}
	}
	if ur.Rules == nil {
		ur.Rules = []policy.Rule{}
	}
	if ur.Apps == nil {
		ur.Apps = map[string]policy.AppPolicy{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var env policy.Envelope
	if _, err := doJSON(ctx, id.cp, http.MethodPut, joinURL(id.resp.ControlURL, "/v1/self/rules"), nil, ur, &env); err != nil {
		return fmt.Errorf("mobile: set user rules: %w", err)
	}
	if b, err := json.Marshal(ur); err == nil {
		if err := writeFileAtomic(e.stateDir, fileUserRules, b); err != nil {
			e.log.Warn("persist user rules", "err", err)
		}
	}
	_, err := e.applyEnvelope(ctx, id, &env)
	return err
}

// SetAppPolicy sets one app's per-network verdicts ("allow","block","ask" or "" to unset)
// in the user layer.
func (e *Engine) SetAppPolicy(pkg string, wifi, cellular, roaming string) error {
	if pkg == "" {
		return errors.New("mobile: empty package name")
	}
	ap := policy.AppPolicy{WiFi: policy.Action(wifi), Cellular: policy.Action(cellular), Roaming: policy.Action(roaming)}
	for _, a := range []policy.Action{ap.WiFi, ap.Cellular, ap.Roaming} {
		switch a {
		case "", policy.ActionAllow, policy.ActionBlock, policy.ActionAsk:
		default:
			return fmt.Errorf("mobile: invalid action %q", a)
		}
	}
	ur := e.currentUserRules()
	if ap == (policy.AppPolicy{}) {
		delete(ur.Apps, pkg)
	} else {
		ur.Apps[pkg] = ap
	}
	return e.putUserRules(ur)
}

// currentUserRules returns the user layer as the Control Plane stores it (GET /v1/self/rules),
// so a change made on another device of the user, or the tenant's app policies merged into
// the snapshot, are never confused with it. Offline it falls back to the last layer sent from
// this device, then to the user rules visible in the snapshot.
func (e *Engine) currentUserRules() *api.UserRules {
	ur, err := e.fetchUserRules()
	if err == nil {
		return ur
	}
	e.log.Warn("user rules from the control plane", "err", err)
	ur = &api.UserRules{}
	if b, err := readStateFile(e.stateDir, fileUserRules); err == nil && json.Unmarshal(b, ur) == nil {
		if ur.Apps == nil {
			ur.Apps = map[string]policy.AppPolicy{}
		}
		return ur
	}
	ur.Apps = map[string]policy.AppPolicy{}
	e.snapMu.RLock()
	defer e.snapMu.RUnlock()
	if e.snap != nil {
		for _, r := range e.snap.Firewall.Rules {
			if r.Source == policy.SourceUser {
				ur.Rules = append(ur.Rules, r)
			}
		}
		for k, v := range e.snap.Firewall.Apps {
			ur.Apps[k] = v
		}
	}
	return ur
}

// fetchUserRules reads the stored user layer from the Control Plane and caches it.
func (e *Engine) fetchUserRules() (*api.UserRules, error) {
	id := e.en.Load()
	if id == nil {
		return nil, errors.New("mobile: not enrolled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var ur api.UserRules
	if _, err := doJSON(ctx, id.cp, http.MethodGet, joinURL(id.resp.ControlURL, "/v1/self/rules"), nil, nil, &ur); err != nil {
		return nil, err
	}
	if ur.Apps == nil {
		ur.Apps = map[string]policy.AppPolicy{}
	}
	if b, err := json.Marshal(&ur); err == nil {
		if err := writeFileAtomic(e.stateDir, fileUserRules, b); err != nil {
			e.log.Warn("persist user rules", "err", err)
		}
	}
	return &ur, nil
}

// RecentFlows returns JSON []api.FlowRecord, newest first.
func (e *Engine) RecentFlows(limit int) string {
	recs := []api.FlowRecord{}
	if fw := e.lastFW.Load(); fw != nil {
		recs = fw.RecentFlows(limit)
	}
	b, _ := json.Marshal(recs)
	return string(b)
}

// appStatJSON is one AppStats element (firewall counters plus DNS counters).
type appStatJSON struct {
	firewall.AppStat
	DNSQueries uint64 `json:"dnsQueries"`
	DNSBlocked uint64 `json:"dnsBlocked"`
}

// AppStats returns per-app traffic statistics JSON.
func (e *Engine) AppStats() string {
	out := []appStatJSON{}
	idx := map[string]int{}
	if fw := e.lastFW.Load(); fw != nil {
		for _, s := range fw.AppStats() {
			idx[s.App] = len(out)
			out = append(out, appStatJSON{AppStat: s})
		}
	}
	if d := e.lastDNS.Load(); d != nil {
		for _, s := range d.Stats() {
			i, ok := idx[s.App]
			if !ok {
				i = len(out)
				out = append(out, appStatJSON{AppStat: firewall.AppStat{App: s.App}})
			}
			out[i].DNSQueries, out[i].DNSBlocked = s.Queries, s.Blocked
		}
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// statusJSON is the Status result.
type statusJSON struct {
	State           string            `json:"state"`
	Error           string            `json:"error,omitempty"`
	Enrolled        bool              `json:"enrolled"`
	DeviceID        string            `json:"deviceId,omitempty"`
	Edge            string            `json:"edge,omitempty"`
	Network         string            `json:"network"`
	SnapshotVersion uint64            `json:"snapshotVersion"`
	Stale           bool              `json:"stale"`
	PostureFailing  []string          `json:"postureFailing,omitempty"`
	PQ              bool              `json:"pq"`
	Kex             string            `json:"kex,omitempty"`
	Epoch           uint64            `json:"epoch"`
	LastHandshake   int64             `json:"lastHandshake,omitempty"` // unix seconds
	CertExpiresAt   string            `json:"certExpiresAt,omitempty"` // device certificate NotAfter, RFC 3339 UTC
	NeedsSignIn     bool              `json:"needsSignIn,omitempty"`   // off for too long: StartReauth, then CompleteReauth (ADR-0074)
	DeviceKey       string            `json:"deviceKey,omitempty"`     // "hardware" or "software" (ADR-0067)
	TxBytes         uint64            `json:"txBytes"`
	RxBytes         uint64            `json:"rxBytes"`
	MeshDirectPeers int               `json:"meshDirectPeers,omitempty"`
	Transport       string            `json:"transport,omitempty"` // "udp" or "tcp" while running (ADR-0056)
	Update          *api.ClientUpdate `json:"update,omitempty"`
}

// Status returns the engine status JSON. "pq" is true and "kex" is set only when the live
// session-setup connection was verified to use X25519MLKEM768.
func (e *Engine) Status() string {
	st := statusJSON{Network: string(*e.network.Load())}
	e.statusMu.Lock()
	st.State, st.Error = e.state, e.lastErr
	e.statusMu.Unlock()
	now := time.Now()
	if id := e.en.Load(); id != nil {
		st.Enrolled, st.DeviceID = true, id.resp.DeviceID
		st.CertExpiresAt = id.leaf().NotAfter.UTC().Format(time.RFC3339)
		st.DeviceKey = "software"
		if _, ok := id.cert.Load().PrivateKey.(*hardwareKey); ok {
			st.DeviceKey = "hardware"
		}
		st.Update = id.update.Load()
		if r := id.refusal.Load(); r != nil {
			st.State, st.Error = StateError, r.err.Error()
			st.NeedsSignIn = errors.Is(r.err, certreturn.ErrSignIn)
		}
	}
	e.snapMu.RLock()
	if e.snap != nil {
		st.SnapshotVersion = e.snap.Version
		st.Stale = e.snap.Stale(time.Now())
		if len(e.snap.PostureFailing) > 0 {
			st.PostureFailing = e.snap.PostureFailing
		}
	}
	e.snapMu.RUnlock()
	if rs := e.running.Load(); rs != nil {
		rs.sessMu.Lock()
		st.Edge, st.Epoch = rs.sess.edge.ID, rs.sess.resp.Epoch
		if rs.sess.pq && rs.sess.kex == "X25519MLKEM768" {
			st.PQ, st.Kex = true, rs.sess.kex
		}
		rs.sessMu.Unlock()
		st.LastHandshake, st.TxBytes, st.RxBytes = peerStats(rs.dev)
		st.Transport = rs.tb.Mode().String()
		if rs.meshRouter != nil {
			st.MeshDirectPeers = rs.meshRouter.directPeers()
		}
		// Never report "connected" for a dead tunnel, even before the session loop notices.
		if st.State == StateConnected {
			if age := e.handshakeAge(rs, st.LastHandshake, now); age > e.livenessTimeout {
				st.State, st.Error = StateConnecting, fmt.Sprintf("no WireGuard handshake for %s", age.Round(time.Second))
			}
		}
	}
	b, _ := json.Marshal(st)
	return string(b)
}

// peerStats reads handshake time and byte counters from wireguard-go's UAPI.
func peerStats(dev *device.Device) (hs int64, tx, rx uint64) {
	var buf bytes.Buffer
	if err := dev.IpcGetOperation(&buf); err != nil {
		return
	}
	defer clear(buf.Bytes()) // contains the private key and PSK: never convert to string
	for line := range bytes.Lines(buf.Bytes()) {
		k, v, ok := bytes.Cut(bytes.TrimSpace(line), []byte("="))
		if !ok {
			continue
		}
		switch string(k) {
		case "last_handshake_time_sec":
			hs, _ = strconv.ParseInt(string(v), 10, 64)
		case "tx_bytes":
			tx, _ = strconv.ParseUint(string(v), 10, 64)
		case "rx_bytes":
			rx, _ = strconv.ParseUint(string(v), 10, 64)
		}
	}
	return
}

func (e *Engine) isConnected() bool {
	e.statusMu.Lock()
	defer e.statusMu.Unlock()
	return e.state == StateConnected
}

func (e *Engine) setState(state, errMsg string) {
	e.statusMu.Lock()
	changed := e.state != state || e.lastErr != errMsg
	e.state, e.lastErr = state, errMsg
	e.statusMu.Unlock()
	if changed {
		e.emit("state", map[string]any{"state": state, "error": errMsg})
	}
}

func (e *Engine) emitRaw(kind, payload string) {
	if e.platform != nil {
		e.platform.OnEvent(kind, payload)
	}
}

func (e *Engine) emit(kind string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	e.emitRaw(kind, string(b))
}

func (e *Engine) emitError(op string, err error) {
	e.emit("error", map[string]string{"op": op, "message": err.Error()})
}

// statePath is used by tests.
func (e *Engine) statePath(name string) string { return filepath.Join(e.stateDir, name) }

// KillSwitch reports whether the desktop kill switch should be on: true unless the device's
// snapshot sets firewall.disableKillSwitch (issues #78, #79). Go-only.
func (e *Engine) KillSwitch() bool {
	e.snapMu.RLock()
	defer e.snapMu.RUnlock()
	return e.snap == nil || !e.snap.Firewall.DisableKillSwitch
}

// LocalNetworks returns the networks kept outside the tunnel (ADR-0054): the snapshot's
// excluded networks minus its tunnel networks. Nil without a snapshot (full tunnel). Go-only.
func (e *Engine) LocalNetworks() []netip.Prefix {
	e.snapMu.RLock()
	defer e.snapMu.RUnlock()
	if e.snap == nil {
		return nil
	}
	return netset.Bypass(e.snap.Firewall.ExcludedNetworks, e.snap.Firewall.TunnelNetworks)
}

// LocalNames returns the DNS suffixes resolved by the physical network's resolver and whether
// mDNS is permitted (ADR-0058). The Control Plane leaves both empty when local networks are not
// reachable. Go-only: Android does not support local names.
func (e *Engine) LocalNames() (suffixes []string, mdns bool) {
	e.snapMu.RLock()
	defer e.snapMu.RUnlock()
	if e.snap == nil {
		return nil, false
	}
	return slices.Clone(e.snap.Firewall.LocalDomains), e.snap.Firewall.LocalMDNS
}

// TunnelRoutes returns the JSON array of VpnService routes (ADR-0054): every address except
// LocalNetworks. See mobile/api.go.
func (e *Engine) TunnelRoutes() string {
	b, _ := json.Marshal(e.tunnelRoutes())
	return string(b)
}

func (e *Engine) tunnelRoutes() []string {
	return netset.Strings(netset.Complement(e.LocalNetworks()))
}

func (e *Engine) meshDirectLinks() bool {
	e.snapMu.RLock()
	c := e.compiled
	e.snapMu.RUnlock()
	return c.MeshDirectLinks()
}

// BypassHosts returns the host names or IPs the core talks to outside the tunnel (Control
// Plane, Edge session URLs and WireGuard endpoints). Go-only: the headless Linux client adds
// host routes for them via the physical gateway; Android uses VpnService.protect instead.
func (e *Engine) BypassHosts() []string {
	id := e.en.Load()
	if id == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	if u, err := url.Parse(id.resp.ControlURL); err == nil {
		add(u.Hostname())
	}
	for _, ed := range id.edgeList() {
		if u, err := url.Parse(ed.SessionURL); err == nil {
			add(u.Hostname())
		}
		if h, _, err := net.SplitHostPort(ed.WGEndpoint); err == nil {
			add(h)
		}
	}
	if rs := e.running.Load(); rs != nil {
		rs.sessMu.Lock()
		if h, _, err := net.SplitHostPort(rs.sess.endpoint); err == nil {
			add(h)
		}
		rs.sessMu.Unlock()
	}
	return out
}

// SendKeepalives sends an immediate WireGuard keepalive to peers with a current keypair
// so the Edge learns a new outer address after an uplink switch (ADR-0052). It is a no-op
// when the tunnel is not running. Go-only (not exported by gomobile).
func (e *Engine) SendKeepalives() {
	if rs := e.running.Load(); rs != nil && rs.dev != nil {
		rs.dev.SendKeepalivesToPeersWithCurrentKeypair()
	}
}

// ProbeTarget returns the host:port of the current Edge's session URL for uplink probes
// (ADR-0052), falling back to the first configured Edge's session URL and then to the
// Control Plane URL. Go-only (not exported by gomobile).
func (e *Engine) ProbeTarget() string {
	if rs := e.running.Load(); rs != nil {
		rs.sessMu.Lock()
		var sessionURL string
		if rs.sess != nil {
			sessionURL = rs.sess.edge.SessionURL
		}
		rs.sessMu.Unlock()
		if hp := urlHostPort(sessionURL); hp != "" {
			return hp
		}
	}
	id := e.en.Load()
	if id == nil {
		return ""
	}
	for _, ed := range id.edgeList() {
		if hp := urlHostPort(ed.SessionURL); hp != "" {
			return hp
		}
	}
	return urlHostPort(id.resp.ControlURL)
}

func urlHostPort(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}
