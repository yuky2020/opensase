package mobile

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/firewall"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/tunneladdr"
)

const (
	meshDefaultUDPPort = 51821
	meshPortTries      = 8

	// Random fallback range 20000-29999, below the ephemeral ranges of Windows, Linux and macOS.
	meshRandomPortMin   = 20000
	meshRandomPortCount = 10000

	meshReportInterval     = 2 * time.Minute
	meshDefaultPollSeconds = 60
	meshDefaultRetry       = 2 * time.Minute
	meshDefaultHandshake   = 5 * time.Second
	meshDefaultRotate      = 30 * time.Minute
	meshDialTimeout        = 2 * time.Second
	meshLinkRefresh        = 2 * time.Second
	meshHandshakeFresh     = 180 * time.Second
	meshMaxHandshakes      = 8
	meshKeepaliveInterval  = 25
	meshDiscoveryTimeout   = 15 * time.Second
	meshHandshakePollStep  = 50 * time.Millisecond
)

var meshSyntheticPrefix = netip.MustParsePrefix(policy.SyntheticPrefix)

// meshReserved6 is the whole OpenSASE IPv6 range: device tunnel pool, IPv6 synthetic
// addresses (policy.SyntheticPrefix6) and the dev network. Never a direct-link candidate.
var meshReserved6 = netip.MustParsePrefix("fd7a:5a5e::/32")

// meshDiscovery is the Control Plane side of discovery; the engine implements it with doJSON,
// tests with a fake.
type meshDiscovery interface {
	report(ctx context.Context, req api.MeshCandidatesRequest) error
	peers(ctx context.Context) (api.MeshPeersResponse, error)
}

type meshConfig struct {
	port          uint16              // UDP port; TLS on port+1. 0 = choose (decision 5)
	localAddrs    func() []netip.Addr // LAN addresses for candidates; nil = net.InterfaceAddrs
	bypass        meshBypassFunc      // hook for public candidates (ADR-0034); nil = engine hook or none
	fwmark        uint32              // SO_MARK for the mesh UDP socket (Linux, ADR-0034); 0 = engine value or none
	allowLoopback bool                // tests only: accept 127.0.0.1 candidates
	retry         time.Duration       // default 2 min
	handshake     time.Duration       // WireGuard handshake wait per candidate, default 5 s
	rotate        time.Duration       // PSK rotation by the initiator, default 30 min

	listenTCP func(ctx context.Context, port uint16) (net.Listener, error) // tests only: replaces the TCP listen; nil = real listener
}

// meshLiveState is an immutable view of tunnel addresses with a fresh WireGuard handshake,
// read lock-free per packet by linkUp and by Status.
type meshLiveState struct {
	addrs map[netip.Addr]struct{}
	peers int
}

// meshDiscoveredPeer is an immutable peer record parsed from the latest GET /v1/mesh/peers.
type meshDiscoveredPeer struct {
	deviceID   string
	userID     string
	tunnel4    netip.Addr
	tunnel6    netip.Addr
	wgPub      [32]byte
	hasWGPub   bool
	certSerial string
	candidates []api.MeshCandidate
}

// meshPeerState tracks an active or attempted direct link to one peer.
// deviceID, wgPub, certSerial, tunnel4 and tunnel6 are immutable after creation;
// all other fields are guarded by meshManager.mu.
type meshPeerState struct {
	deviceID   string
	wgPub      [32]byte
	certSerial string
	tunnel4    netip.Addr
	tunnel6    netip.Addr

	installed bool
	initiator bool
	linkID    string
	epoch     uint64
	endpoint  netip.AddrPort
	candKind  string
	bypassIP  netip.Addr
	nextTry   time.Time
	nextRot   time.Time
	liveAt    time.Time // last time the WireGuard handshake was fresh (or the link was installed)
	dialing   bool
	cancel    context.CancelFunc
}

type meshCandidateTarget struct {
	udp  netip.AddrPort
	kind string
}

// swapMeshRouter is a meshRouter whose active manager can be swapped atomically at runtime
// as MeshDirectLinks turns on and off. A nil target behaves as a no-op (all packets go to
// the Edge).
type swapMeshRouter struct {
	cur atomic.Pointer[meshManager]
}

var _ meshRouter = (*swapMeshRouter)(nil)

func (r *swapMeshRouter) linkUp(dst netip.Addr) bool {
	m := r.cur.Load()
	if m == nil {
		return false
	}
	return m.linkUp(dst)
}

func (r *swapMeshRouter) directPeers() int {
	m := r.cur.Load()
	if m == nil {
		return 0
	}
	return m.directPeers()
}

func (r *swapMeshRouter) notifyLocalAddrs() {
	if m := r.cur.Load(); m != nil {
		m.notifyLocalAddrs()
	}
}

// meshDevTUN adapts a shared *meshTUN to the lifecycle of one wireguard-go device.
// Closing it unblocks the device's Read and Events goroutines without closing the
// underlying meshTUN, so a subsequent meshManager can reuse the same meshTUN if
// MeshDirectLinks is turned off and back on during one tunnel run.
type meshDevTUN struct {
	mt     *meshTUN
	events chan tun.Event
	closed chan struct{}
	once   sync.Once
}

var _ tun.Device = (*meshDevTUN)(nil)

func newMeshDevTUN(mt *meshTUN) *meshDevTUN {
	return &meshDevTUN{
		mt:     mt,
		events: make(chan tun.Event),
		closed: make(chan struct{}),
	}
}

func (d *meshDevTUN) File() *os.File { return nil }

func (d *meshDevTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	case <-d.mt.closed:
		return 0, os.ErrClosed
	default:
	}
	if len(bufs) == 0 {
		return 0, nil
	}
	var pkt []byte
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	case <-d.mt.closed:
		return 0, os.ErrClosed
	case pkt = <-d.mt.q:
	}
	n := 0
	for {
		sizes[n] = copy(bufs[n][offset:], pkt) //nolint:gosec // G602: tun.Device.Read caller provides len(sizes) >= len(bufs)
		n++
		if n == len(bufs) {
			return n, nil
		}
		select {
		case <-d.closed:
			return n, nil
		case <-d.mt.closed:
			return n, nil
		default:
		}
		select {
		case pkt = <-d.mt.q:
		default:
			return n, nil
		}
	}
}

func (d *meshDevTUN) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	default:
	}
	return d.mt.Write(bufs, offset)
}

func (d *meshDevTUN) MTU() (int, error) { return d.mt.MTU() }

func (d *meshDevTUN) Name() (string, error) { return d.mt.Name() }

func (d *meshDevTUN) Events() <-chan tun.Event { return d.events }

func (d *meshDevTUN) BatchSize() int { return d.mt.BatchSize() }

func (d *meshDevTUN) Close() error {
	d.once.Do(func() {
		close(d.closed)
		close(d.events)
	})
	return nil
}

// meshManager owns the direct-link WireGuard device, TCP handshake listener, discovery
// loops and initiator/responder state while MeshDirectLinks is enabled (ADR-0034).
type meshManager struct {
	en      *enrollment
	fw      *firewall.FilteringTUN
	mt      *meshTUN
	disc    meshDiscovery
	local4  netip.Addr
	local6  netip.Addr
	protect protectFunc
	log     *slog.Logger
	cfg     meshConfig

	wgPub   [32]byte // immutable after run() generates the key pair
	dev     atomic.Pointer[device.Device]
	udpPort atomic.Uint32
	live    atomic.Pointer[meshLiveState]

	// Lock ordering: always ipcMu before mu, never mu before ipcMu.
	// bypassMu is a leaf lock; never acquire ipcMu or mu while holding bypassMu.
	ipcMu      sync.Mutex
	mu         sync.Mutex
	discovered map[string]*meshDiscoveredPeer
	links      map[string]*meshPeerState

	bypassSlot *atomic.Pointer[meshBypassFunc]
	bypassMu   sync.Mutex
	bypass     map[netip.Addr]int

	reportNotify chan struct{}

	workWG sync.WaitGroup
}

var _ meshRouter = (*meshManager)(nil)

func newMeshManager(en *enrollment, fw *firewall.FilteringTUN, mt *meshTUN, disc meshDiscovery,
	local4, local6 netip.Addr, protect protectFunc, log *slog.Logger, cfg meshConfig) *meshManager {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if local4.IsValid() {
		local4 = local4.Unmap().WithZone("")
	}
	if local6.IsValid() {
		local6 = local6.Unmap().WithZone("")
	}
	var localAddrsSlot *atomic.Pointer[[]netip.Addr]
	var bypassSlot *atomic.Pointer[meshBypassFunc]
	if cp, ok := disc.(cpMeshDiscovery); ok && cp.id != nil {
		if cfg.localAddrs == nil {
			localAddrsSlot = cp.id.localAddrs
		}
		if cfg.fwmark == 0 && cp.id.socketMark != nil {
			cfg.fwmark = cp.id.socketMark.Load()
		}
		if cfg.bypass == nil {
			bypassSlot = cp.id.meshBypass
		}
	}
	if cfg.localAddrs == nil {
		if localAddrsSlot != nil {
			cfg.localAddrs = func() []netip.Addr {
				if p := localAddrsSlot.Load(); p != nil && len(*p) > 0 {
					return *p
				}
				return defaultMeshLocalAddrs()
			}
		} else {
			cfg.localAddrs = defaultMeshLocalAddrs
		}
	}
	if cfg.retry <= 0 {
		cfg.retry = meshDefaultRetry
	}
	if cfg.handshake <= 0 {
		cfg.handshake = meshDefaultHandshake
	}
	if cfg.rotate <= 0 {
		cfg.rotate = meshDefaultRotate
	}
	m := &meshManager{
		en:           en,
		fw:           fw,
		mt:           mt,
		disc:         disc,
		local4:       local4,
		local6:       local6,
		protect:      protect,
		log:          log,
		cfg:          cfg,
		discovered:   make(map[string]*meshDiscoveredPeer),
		links:        make(map[string]*meshPeerState),
		bypassSlot:   bypassSlot,
		bypass:       make(map[netip.Addr]int),
		reportNotify: make(chan struct{}, 1),
	}
	m.live.Store(&meshLiveState{})
	return m
}

// linkUp reports whether dst is a tunnel address of a peer whose WireGuard handshake is
// newer than 180 s. Lock-free; called per outbound packet.
func (m *meshManager) linkUp(dst netip.Addr) bool {
	if !dst.IsValid() || dst.Zone() != "" {
		return false
	}
	v := m.live.Load()
	if v == nil || len(v.addrs) == 0 {
		return false
	}
	_, ok := v.addrs[dst.Unmap()]
	return ok
}

// directPeers returns the number of peers with a live direct link.
func (m *meshManager) directPeers() int {
	v := m.live.Load()
	if v == nil {
		return 0
	}
	return v.peers
}

func (m *meshManager) listenPort() uint16 {
	v := m.udpPort.Load()
	if v > math.MaxUint16 {
		return 0
	}
	return uint16(v)
}

// notifyLocalAddrs wakes the manager to report candidates promptly after local addresses change.
func (m *meshManager) notifyLocalAddrs() {
	if m == nil || m.reportNotify == nil {
		return
	}
	select {
	case m.reportNotify <- struct{}{}:
	default:
	}
}

// run starts the mesh WireGuard device, TCP handshake listener and discovery loops, blocking
// until ctx is cancelled, then tears down all resources cleanly.
func (m *meshManager) run(ctx context.Context) {
	defer func() {
		m.live.Store(&meshLiveState{})
		if m.fw != nil {
			m.fw.SetMeshPeers(m.local4, m.local6, nil)
		}
	}()
	if m.en == nil || m.en.ca == nil || m.en.root == nil || m.mt == nil || m.disc == nil {
		m.log.Warn("mesh manager not started: missing enrollment, mesh TUN or discovery")
		return
	}

	key, err := newWGKey()
	if err != nil {
		m.log.Warn("mesh WireGuard key generation failed", "err", err)
		return
	}
	copy(m.wgPub[:], key.pub)

	dev, ln, port, err := m.bindPorts(ctx, key)
	if err != nil {
		if ctx.Err() == nil {
			m.log.Warn("mesh port bind failed", "err", err)
		}
		return
	}
	m.dev.Store(dev)
	m.udpPort.Store(uint32(port))

	runCtx, runCancel := context.WithCancel(ctx)
	var acceptWG sync.WaitGroup
	defer func() {
		m.live.Store(&meshLiveState{})
		runCancel()
		_ = ln.Close()
		acceptWG.Wait()
		m.workWG.Wait()
		m.dev.Store(nil)
		dev.Close()
		m.udpPort.Store(0)
		m.drainMeshTUN()
		m.mu.Lock()
		clear(m.links)
		clear(m.discovered)
		m.mu.Unlock()
		m.clearBypasses()
	}()

	m.log.Info("mesh manager started", "udpPort", port, "tlsPort", port+1)

	// Report candidates and fetch the initial peer list before accepting handshakes;
	// the TCP listener is already bound so early peers wait in the kernel backlog.
	m.reportCandidates(runCtx, port)
	pollInterval := m.syncPeers(runCtx)
	if runCtx.Err() != nil {
		return
	}

	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		m.acceptLoop(runCtx, ln)
	}()

	m.reconcileInitiators(runCtx)

	reportTicker := time.NewTicker(meshReportInterval)
	defer reportTicker.Stop()
	pollTimer := time.NewTimer(pollInterval)
	defer pollTimer.Stop()
	liveTicker := time.NewTicker(meshLinkRefresh)
	defer liveTicker.Stop()

	var reconcileTicker *time.Ticker
	var reconcileC <-chan time.Time
	if rt := min(m.cfg.retry, m.cfg.rotate); rt < meshLinkRefresh {
		reconcileTicker = time.NewTicker(max(50*time.Millisecond, rt))
		defer reconcileTicker.Stop()
		reconcileC = reconcileTicker.C
	}

	for {
		select {
		case <-runCtx.Done():
			return
		case <-reportTicker.C:
			m.reportCandidates(runCtx, port)
		case <-m.reportNotify:
			m.reportCandidates(runCtx, port)
			reportTicker.Reset(meshReportInterval)
		case <-pollTimer.C:
			pollInterval = m.syncPeers(runCtx)
			pollTimer.Reset(pollInterval)
			m.reconcileInitiators(runCtx)
		case <-liveTicker.C:
			m.refreshLive()
			m.reconcileInitiators(runCtx)
		case <-reconcileC:
			m.reconcileInitiators(runCtx)
		}
	}
}

func (m *meshManager) drainMeshTUN() {
	if m.mt == nil {
		return
	}
	for {
		select {
		case <-m.mt.q:
		default:
			return
		}
	}
}

func (m *meshManager) bindPorts(ctx context.Context, key *wgKey) (*device.Device, net.Listener, uint16, error) {
	if m.cfg.port != 0 {
		if m.cfg.port == math.MaxUint16 {
			return nil, nil, 0, errors.New("mesh: port 65535 leaves no room for TLS port+1")
		}
		return m.bindFixedPort(ctx, key, m.cfg.port)
	}
	// Decision 5: try UDP 51821 with TCP 51822 first.
	if dev, ln, port, err := m.bindFixedPort(ctx, key, meshDefaultUDPPort); err == nil {
		return dev, ln, port, nil
	}
	// On a conflict, take an OS-assigned UDP port P with TCP P+1 free, up to 8 tries.
	var lastErr error
	for range meshPortTries {
		if err := ctx.Err(); err != nil {
			return nil, nil, 0, err
		}
		dev, err := m.openMeshDevice(key, 0)
		if err != nil {
			lastErr = err
			continue
		}
		port, err := readMeshListenPort(dev)
		if err != nil || port == 0 || port == math.MaxUint16 {
			dev.Close()
			if err != nil {
				lastErr = err
			} else {
				lastErr = errors.New("mesh: OS assigned unusable UDP port")
			}
			continue
		}
		ln, err := m.listenTCP(ctx, port+1)
		if err == nil {
			return dev, ln, port, nil
		}
		dev.Close()
		lastErr = err
	}
	// Windows assigns UDP ports consecutively and reserves blocks of hundreds of ports for
	// TCP only, so all OS-assigned tries can land in one reserved block. Fall back to random
	// ports below the OS ephemeral ranges.
	for range meshPortTries {
		if err := ctx.Err(); err != nil {
			return nil, nil, 0, err
		}
		port := uint16(meshRandomPortMin + mathrand.IntN(meshRandomPortCount)) //nolint:gosec // G404: a port number, not a secret
		dev, ln, bound, err := m.bindFixedPort(ctx, key, port)
		if err == nil {
			return dev, ln, bound, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("mesh: failed to bind UDP/TCP port pair")
	}
	return nil, nil, 0, lastErr
}

func (m *meshManager) bindFixedPort(ctx context.Context, key *wgKey, port uint16) (*device.Device, net.Listener, uint16, error) {
	ln, err := m.listenTCP(ctx, port+1)
	if err != nil {
		return nil, nil, 0, err
	}
	dev, err := m.openMeshDevice(key, port)
	if err != nil {
		_ = ln.Close()
		return nil, nil, 0, err
	}
	return dev, ln, port, nil
}

func (m *meshManager) openMeshDevice(key *wgKey, port uint16) (*device.Device, error) {
	wgLog := m.log.With("component", "mesh-wireguard")
	devTUN := newMeshDevTUN(m.mt)
	dev := device.NewDevice(devTUN, newProtectedBind(m.protect, wgLog), &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   func(format string, args ...any) { wgLog.Warn(fmt.Sprintf(format, args...)) },
	})
	cfg := uapiMeshDevice(key, port, m.cfg.fwmark)
	err := dev.IpcSetOperation(bytes.NewReader(cfg))
	clear(cfg)
	if err == nil {
		err = dev.Up()
	}
	if err != nil {
		dev.Close()
		return nil, err
	}
	return dev, nil
}

func (m *meshManager) listenTCP(ctx context.Context, port uint16) (net.Listener, error) {
	if m.cfg.listenTCP != nil {
		return m.cfg.listenTCP(ctx, port)
	}
	lc := net.ListenConfig{Control: meshProtectControl(m.protect)}
	return lc.Listen(ctx, "tcp", net.JoinHostPort("", strconv.Itoa(int(port))))
}

func (m *meshManager) reportCandidates(ctx context.Context, port uint16) {
	cands := meshLocalCandidates(m.cfg.localAddrs(), port)
	req := api.MeshCandidatesRequest{
		WGPublicKey: base64.StdEncoding.EncodeToString(m.wgPub[:]),
		MeshPort:    port,
		Candidates:  cands,
	}
	rctx, cancel := context.WithTimeout(ctx, meshDiscoveryTimeout)
	defer cancel()
	if err := m.disc.report(rctx, req); err != nil && ctx.Err() == nil {
		m.log.Warn("mesh candidate report failed", "err", err)
	}
}

func (m *meshManager) syncPeers(ctx context.Context) time.Duration {
	rctx, cancel := context.WithTimeout(ctx, meshDiscoveryTimeout)
	defer cancel()
	resp, err := m.disc.peers(rctx)
	if err != nil {
		if ctx.Err() == nil {
			m.log.Warn("mesh peer poll failed", "err", err)
		}
		return time.Duration(meshDefaultPollSeconds) * time.Second
	}

	pollSec := resp.PollAfterSeconds
	if pollSec <= 0 {
		pollSec = meshDefaultPollSeconds
	}

	selfID := m.en.resp.DeviceID
	nextDisc := make(map[string]*meshDiscoveredPeer, len(resp.Peers))
	fwPeers := make([]firewall.MeshPeerInfo, 0, len(resp.Peers))
	for _, p := range resp.Peers {
		if p.DeviceID == "" || p.DeviceID == selfID {
			continue
		}
		ip4 := parseTunnelAddr(p.TunnelIPv4)
		if !ip4.Is4() {
			ip4 = netip.Addr{}
		}
		ip6 := parseTunnelAddr(p.TunnelIPv6)
		if !ip6.Is6() {
			ip6 = netip.Addr{}
		}
		if !ip4.IsValid() && !ip6.IsValid() {
			continue
		}
		dp := &meshDiscoveredPeer{
			deviceID:   p.DeviceID,
			userID:     p.UserID,
			tunnel4:    ip4,
			tunnel6:    ip6,
			certSerial: p.CertSerial,
			candidates: append([]api.MeshCandidate(nil), p.Candidates...),
		}
		if p.WGPublicKey != "" {
			if pub, perr := decodeMeshWGPub(p.WGPublicKey); perr == nil && pub != m.wgPub {
				dp.wgPub = pub
				dp.hasWGPub = true
			}
		}
		nextDisc[p.DeviceID] = dp
		fwPeers = append(fwPeers, firewall.MeshPeerInfo{
			DeviceID:   dp.deviceID,
			UserID:     dp.userID,
			TunnelIPv4: dp.tunnel4,
			TunnelIPv6: dp.tunnel6,
		})
	}

	// A WireGuard key listed for two devices cannot be trusted for either: one of them
	// registered the other's key. Neither gets a direct link (the Control Plane refuses such
	// registrations too).
	keyOwners := make(map[[32]byte]int, len(nextDisc))
	for _, dp := range nextDisc {
		if dp.hasWGPub {
			keyOwners[dp.wgPub]++
		}
	}
	for _, dp := range nextDisc {
		if dp.hasWGPub && keyOwners[dp.wgPub] > 1 {
			dp.hasWGPub = false
			dp.wgPub = [32]byte{}
		}
	}

	var (
		toCancel        []context.CancelFunc
		toRemove        [][32]byte
		removedIDs      []string
		toReleaseBypass []netip.Addr
	)
	m.ipcMu.Lock()
	m.mu.Lock()
	m.discovered = nextDisc
	for id, st := range m.links {
		dp, exists := nextDisc[id]
		if !exists || dp.certSerial != st.certSerial || !dp.hasWGPub || dp.wgPub != st.wgPub ||
			dp.tunnel4 != st.tunnel4 || dp.tunnel6 != st.tunnel6 {
			if st.cancel != nil {
				toCancel = append(toCancel, st.cancel)
			}
			if st.installed {
				toRemove = append(toRemove, st.wgPub)
				removedIDs = append(removedIDs, id)
			}
			if st.bypassIP.IsValid() {
				toReleaseBypass = append(toReleaseBypass, st.bypassIP)
				st.bypassIP = netip.Addr{}
			}
			delete(m.links, id)
		}
	}
	m.mu.Unlock()
	if m.fw != nil {
		m.fw.SetMeshPeers(m.local4, m.local6, fwPeers)
	}
	for _, pub := range toRemove {
		m.removeWGPeer(pub)
	}
	m.ipcMu.Unlock()

	for _, c := range toCancel {
		c()
	}
	for _, addr := range toReleaseBypass {
		m.releaseBypass(addr)
	}
	for _, id := range removedIDs {
		m.log.Info("mesh direct link torn down", "peer", id)
	}
	if len(toRemove) > 0 {
		m.refreshLive()
	}
	return time.Duration(pollSec) * time.Second
}

func (m *meshManager) peerCheck(deviceID string) (string, [32]byte, bool) {
	m.mu.Lock()
	dp := m.discovered[deviceID]
	m.mu.Unlock()
	if dp == nil || !dp.hasWGPub || dp.certSerial == "" {
		return "", [32]byte{}, false
	}
	return dp.certSerial, dp.wgPub, true
}

// Limits for inbound handshakes, which arrive before any authentication: anyone who can
// reach the TLS port could otherwise hold every slot (review of #61).
const (
	meshMaxPerSource      = 2               // concurrent inbound handshakes per source address
	meshInboundTimeout    = 5 * time.Second // whole inbound TLS handshake and hello exchange
	meshAcceptBackoffMax  = time.Second
	meshAcceptBackoffBase = 50 * time.Millisecond
)

func (m *meshManager) acceptLoop(ctx context.Context, ln net.Listener) {
	sem := make(chan struct{}, meshMaxHandshakes)
	var srcMu sync.Mutex
	perSrc := make(map[netip.Addr]int)
	backoff := time.Duration(0)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			m.log.Debug("mesh accept failed", "err", err)
			backoff = min(max(2*backoff, meshAcceptBackoffBase), meshAcceptBackoffMax)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}
		backoff = 0
		var src netip.Addr
		if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			src = ta.AddrPort().Addr().Unmap()
		}
		srcMu.Lock()
		if perSrc[src] >= meshMaxPerSource {
			srcMu.Unlock()
			_ = conn.Close()
			continue
		}
		perSrc[src]++
		srcMu.Unlock()
		release := func() {
			srcMu.Lock()
			if perSrc[src]--; perSrc[src] <= 0 {
				delete(perSrc, src)
			}
			srcMu.Unlock()
		}
		select {
		case sem <- struct{}{}:
		default:
			release()
			_ = conn.Close()
			continue
		}
		m.workWG.Add(1)
		go func() {
			defer m.workWG.Done()
			defer func() { <-sem }()
			defer release()
			defer conn.Close()
			hctx, cancel := context.WithTimeout(ctx, meshInboundTimeout)
			defer cancel()
			m.handleInbound(hctx, conn)
		}()
	}
}

func (m *meshManager) handleInbound(ctx context.Context, conn net.Conn) {
	accept := func(peerID, linkID string, epoch uint64) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		ok, _ := m.inboundDecisionLocked(peerID, linkID, epoch)
		return ok
	}
	keys, err := meshRespondWith(ctx, conn, m.en, m.wgPub, m.peerCheck, accept)
	defer clear(keys.PSK[:])
	if err != nil {
		if ctx.Err() == nil {
			m.log.Debug("mesh inbound handshake failed", "err", err)
		}
		return
	}

	var oldBypass netip.Addr
	defer func() {
		if oldBypass.IsValid() {
			m.releaseBypass(oldBypass)
		}
	}()

	m.ipcMu.Lock()
	defer m.ipcMu.Unlock()

	if ctx.Err() != nil {
		return
	}
	dev := m.dev.Load()
	if dev == nil {
		return
	}

	m.mu.Lock()
	dp := m.discovered[keys.PeerDeviceID]
	existing := m.links[keys.PeerDeviceID]
	ok, updateOnly := m.inboundDecisionLocked(keys.PeerDeviceID, keys.LinkID, keys.Epoch)
	if !ok || dp == nil || dp.wgPub != keys.PeerWGPub {
		m.mu.Unlock()
		return
	}
	tunnel4, tunnel6, serial := dp.tunnel4, dp.tunnel6, dp.certSerial
	m.mu.Unlock()

	var cfg []byte
	if updateOnly {
		cfg = uapiMeshPeerPSK(keys.PeerWGPub, keys.PSK)
	} else {
		cfg = uapiMeshPeerAdd(keys.PeerWGPub, keys.PSK, tunnel4, tunnel6, netip.AddrPort{}, 0)
	}
	err = dev.IpcSetOperation(bytes.NewReader(cfg))
	clear(cfg)
	if err != nil {
		m.log.Warn("mesh responder WireGuard configure failed", "peer", keys.PeerDeviceID, "err", err)
		return
	}

	m.mu.Lock()
	if updateOnly && m.links[keys.PeerDeviceID] == existing {
		existing.epoch = keys.Epoch
	} else {
		if prev := m.links[keys.PeerDeviceID]; prev != nil && prev.bypassIP.IsValid() {
			oldBypass = prev.bypassIP
			prev.bypassIP = netip.Addr{}
		}
		m.links[keys.PeerDeviceID] = &meshPeerState{
			deviceID:   keys.PeerDeviceID,
			wgPub:      keys.PeerWGPub,
			certSerial: serial,
			tunnel4:    tunnel4,
			tunnel6:    tunnel6,
			installed:  true,
			linkID:     keys.LinkID,
			epoch:      keys.Epoch,
			liveAt:     time.Now(),
		}
	}
	m.mu.Unlock()

	if updateOnly {
		m.log.Info("mesh PSK rotated", "peer", keys.PeerDeviceID)
	} else {
		m.log.Info("mesh link accepted", "peer", keys.PeerDeviceID)
	}
}

// inboundDecisionLocked decides whether an inbound link (peer, linkID, epoch) is accepted and
// whether it only rotates the PSK of the installed link. The caller holds m.mu.
//   - Glare rule (decision 3): only the peer with the smaller device ID initiates.
//   - The peer must be in discovery with a WireGuard key that no other linked device uses
//     (a device must not take over another device's WireGuard peer).
//   - Same link: epoch+1 rotates; the current epoch again re-syncs a rotation whose answer
//     the initiator lost (both sides then install the PSK of this handshake).
//   - New link: epoch 0 only.
func (m *meshManager) inboundDecisionLocked(peerID, linkID string, epoch uint64) (ok, updateOnly bool) {
	if !meshShouldInitiate(peerID, m.en.resp.DeviceID) {
		return false, false
	}
	dp := m.discovered[peerID]
	if dp == nil || !dp.hasWGPub || (!dp.tunnel4.IsValid() && !dp.tunnel6.IsValid()) {
		return false, false
	}
	for id, st := range m.links {
		if id != peerID && st.installed && st.wgPub == dp.wgPub {
			return false, false
		}
	}
	existing := m.links[peerID]
	if existing != nil && existing.installed && existing.wgPub == dp.wgPub && existing.linkID == linkID {
		if epoch == existing.epoch+1 || epoch == existing.epoch {
			return true, true
		}
		return false, false
	}
	return epoch == 0, false
}

func (m *meshManager) reconcileInitiators(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	now := time.Now()
	selfID := m.en.resp.DeviceID

	m.mu.Lock()
	defer m.mu.Unlock()
	for id, dp := range m.discovered {
		if !meshShouldInitiate(selfID, id) {
			continue
		}
		if !dp.hasWGPub || dp.certSerial == "" || (!dp.tunnel4.IsValid() && !dp.tunnel6.IsValid()) {
			continue
		}
		st := m.links[id]
		if st == nil {
			st = &meshPeerState{
				deviceID:   id,
				wgPub:      dp.wgPub,
				certSerial: dp.certSerial,
				tunnel4:    dp.tunnel4,
				tunnel6:    dp.tunnel6,
			}
			m.links[id] = st
		}
		if st.dialing {
			continue
		}
		if !st.installed {
			if !st.nextTry.IsZero() && now.Before(st.nextTry) {
				continue
			}
			cands := orderMeshCandidates(dp.candidates, m.cfg.allowLoopback)
			if len(cands) == 0 {
				continue
			}
			peerCtx, peerCancel := context.WithCancel(ctx)
			st.dialing = true
			st.cancel = peerCancel
			m.workWG.Add(1)
			go func(st *meshPeerState, cands []meshCandidateTarget) {
				defer m.workWG.Done()
				m.connectPeer(peerCtx, peerCancel, st, cands)
			}(st, cands)
			continue
		}
		if st.initiator && now.Sub(st.liveAt) >= meshHandshakeFresh {
			// The link went stale (peer moved network, NAT mapping expired): drop it and
			// dial again from the current candidates; the Edge path carries traffic meanwhile.
			st.dialing = true
			m.workWG.Add(1)
			go func(st *meshPeerState) {
				defer m.workWG.Done()
				m.removeInitiatorPeer(st)
				m.mu.Lock()
				if m.links[st.deviceID] == st {
					st.dialing = false
					st.nextTry = time.Time{}
				}
				m.mu.Unlock()
				m.log.Info("mesh direct link stale, dialing again", "peer", st.deviceID)
			}(st)
			continue
		}
		if st.initiator && !st.nextRot.IsZero() && !now.Before(st.nextRot) {
			peerCtx, peerCancel := context.WithCancel(ctx)
			st.dialing = true
			st.cancel = peerCancel
			m.workWG.Add(1)
			go func(st *meshPeerState) {
				defer m.workWG.Done()
				m.rotatePeer(peerCtx, peerCancel, st)
			}(st)
		}
	}
}

func (m *meshManager) connectPeer(ctx context.Context, cancel context.CancelFunc, st *meshPeerState, cands []meshCandidateTarget) {
	peerID := st.deviceID
	defer func() {
		cancel()
		m.mu.Lock()
		if m.links[peerID] == st {
			st.dialing = false
			st.cancel = nil
		}
		m.mu.Unlock()
	}()

	d := net.Dialer{
		Timeout: meshDialTimeout,
		Control: meshProtectControl(m.protect),
	}

	for _, cand := range cands {
		if ctx.Err() != nil {
			return
		}
		if m.tryCandidate(ctx, &d, st, cand) {
			return
		}
	}

	m.mu.Lock()
	if m.links[peerID] == st {
		st.nextTry = time.Now().Add(m.cfg.retry)
	}
	m.mu.Unlock()
}

func (m *meshManager) tryCandidate(ctx context.Context, d *net.Dialer, st *meshPeerState, cand meshCandidateTarget) bool {
	peerID := st.deviceID
	var bypassIP netip.Addr
	if cand.kind == api.MeshCandidatePublic {
		addr := cand.udp.Addr()
		ok, err := m.acquireBypass(addr)
		if err != nil {
			if ctx.Err() == nil {
				m.log.Debug("mesh public candidate bypass failed", "peer", peerID, "addr", addr, "err", err)
			}
			return false
		}
		if ok {
			bypassIP = addr
		}
	}
	keepBypass := false
	defer func() {
		if !keepBypass && bypassIP.IsValid() {
			m.releaseBypass(bypassIP)
		}
	}()

	tlsAddr := netip.AddrPortFrom(cand.udp.Addr(), cand.udp.Port()+1).String()
	dialCtx, dialCancel := context.WithTimeout(ctx, meshDialTimeout)
	conn, err := d.DialContext(dialCtx, "tcp", tlsAddr)
	dialCancel()
	if err != nil {
		if ctx.Err() == nil {
			m.log.Debug("mesh candidate dial failed", "peer", peerID, "kind", cand.kind, "err", err)
		}
		return false
	}

	linkID, err := newMeshLinkID()
	if err != nil {
		_ = conn.Close()
		return false
	}
	keys, err := meshInitiate(ctx, conn, m.en, peerID, m.wgPub, linkID, 0, m.peerCheck)
	_ = conn.Close()
	if err != nil {
		clear(keys.PSK[:])
		if ctx.Err() == nil {
			m.log.Debug("mesh candidate handshake failed", "peer", peerID, "kind", cand.kind, "err", err)
		}
		return false
	}

	if !m.installInitiatorPeer(ctx, st, keys, cand.udp) {
		clear(keys.PSK[:])
		return ctx.Err() != nil
	}
	clear(keys.PSK[:])

	if m.waitForHandshake(ctx, st.wgPub, m.cfg.handshake) {
		m.mu.Lock()
		active := m.links[peerID] == st && ctx.Err() == nil
		if active {
			st.initiator = true
			st.linkID = linkID
			st.epoch = 0
			st.endpoint = cand.udp
			st.candKind = cand.kind
			st.bypassIP = bypassIP
			st.nextTry = time.Time{}
			st.nextRot = time.Now().Add(m.cfg.rotate)
			keepBypass = true
		}
		m.mu.Unlock()
		if active {
			m.refreshLive()
			m.log.Info("mesh direct link established", "peer", peerID, "kind", cand.kind)
		}
		return true
	}

	if ctx.Err() != nil {
		return true
	}
	m.log.Debug("mesh WireGuard handshake timed out", "peer", peerID, "kind", cand.kind)
	m.removeInitiatorPeer(st)
	return false
}

func (m *meshManager) bypassHook() meshBypassFunc {
	if m.cfg.bypass != nil {
		return m.cfg.bypass
	}
	if m.bypassSlot != nil {
		if fn := m.bypassSlot.Load(); fn != nil {
			return *fn
		}
	}
	return nil
}

func (m *meshManager) acquireBypass(addr netip.Addr) (bool, error) {
	addr = addr.Unmap()
	m.bypassMu.Lock()
	defer m.bypassMu.Unlock()
	fn := m.bypassHook()
	if fn == nil {
		return false, nil
	}
	if n := m.bypass[addr]; n > 0 {
		m.bypass[addr] = n + 1
		return true, nil
	}
	if err := fn(addr, true); err != nil {
		return false, err
	}
	if m.bypass == nil {
		m.bypass = make(map[netip.Addr]int)
	}
	m.bypass[addr] = 1
	return true, nil
}

func (m *meshManager) releaseBypass(addr netip.Addr) {
	addr = addr.Unmap()
	m.bypassMu.Lock()
	defer m.bypassMu.Unlock()
	n := m.bypass[addr]
	if n <= 0 {
		return
	}
	if n > 1 {
		m.bypass[addr] = n - 1
		return
	}
	delete(m.bypass, addr)
	if fn := m.bypassHook(); fn != nil {
		_ = fn(addr, false)
	}
}

func (m *meshManager) clearBypasses() {
	m.bypassMu.Lock()
	defer m.bypassMu.Unlock()
	if len(m.bypass) == 0 {
		return
	}
	fn := m.bypassHook()
	for addr := range m.bypass {
		delete(m.bypass, addr)
		if fn != nil {
			_ = fn(addr, false)
		}
	}
}

func (m *meshManager) installInitiatorPeer(ctx context.Context, st *meshPeerState, keys meshLinkKeys, ep netip.AddrPort) bool {
	m.ipcMu.Lock()
	defer m.ipcMu.Unlock()

	if ctx.Err() != nil {
		return false
	}
	dev := m.dev.Load()
	if dev == nil {
		return false
	}

	m.mu.Lock()
	stillValid := m.links[st.deviceID] == st && keys.PeerWGPub == st.wgPub
	m.mu.Unlock()
	if !stillValid {
		return false
	}

	cfg := uapiMeshPeerAdd(keys.PeerWGPub, keys.PSK, st.tunnel4, st.tunnel6, ep, meshKeepaliveInterval)
	err := dev.IpcSetOperation(bytes.NewReader(cfg))
	clear(cfg)
	if err != nil {
		m.log.Warn("mesh initiator WireGuard configure failed", "peer", st.deviceID, "err", err)
		return false
	}

	m.mu.Lock()
	if m.links[st.deviceID] == st {
		st.installed = true
		st.liveAt = time.Now()
	}
	m.mu.Unlock()
	return true
}

func (m *meshManager) removeInitiatorPeer(st *meshPeerState) {
	m.ipcMu.Lock()
	defer m.ipcMu.Unlock()

	m.mu.Lock()
	owned := m.links[st.deviceID] == st && st.installed
	if owned {
		st.installed = false
	}
	m.mu.Unlock()
	if owned {
		m.removeWGPeer(st.wgPub)
	}
}

func (m *meshManager) rotatePeer(ctx context.Context, cancel context.CancelFunc, st *meshPeerState) {
	peerID := st.deviceID
	defer func() {
		cancel()
		m.mu.Lock()
		if m.links[peerID] == st {
			st.dialing = false
			st.cancel = nil
		}
		m.mu.Unlock()
	}()

	m.mu.Lock()
	if m.links[peerID] != st || !st.installed || !st.initiator || !st.endpoint.IsValid() {
		m.mu.Unlock()
		return
	}
	linkID := st.linkID
	nextEpoch := st.epoch + 1
	ep := st.endpoint
	candKind := st.candKind
	m.mu.Unlock()

	d := net.Dialer{
		Timeout: meshDialTimeout,
		Control: meshProtectControl(m.protect),
	}
	tlsAddr := netip.AddrPortFrom(ep.Addr(), ep.Port()+1).String()
	dialCtx, dialCancel := context.WithTimeout(ctx, meshDialTimeout)
	conn, err := d.DialContext(dialCtx, "tcp", tlsAddr)
	dialCancel()
	if err != nil {
		m.scheduleRotateRetry(ctx, st, candKind, err)
		return
	}

	keys, err := meshInitiate(ctx, conn, m.en, peerID, m.wgPub, linkID, nextEpoch, m.peerCheck)
	_ = conn.Close()
	defer clear(keys.PSK[:])
	if err != nil {
		m.scheduleRotateRetry(ctx, st, candKind, err)
		return
	}

	m.ipcMu.Lock()
	defer m.ipcMu.Unlock()

	if ctx.Err() != nil {
		return
	}
	dev := m.dev.Load()
	if dev == nil {
		return
	}

	m.mu.Lock()
	ok := m.links[peerID] == st && st.installed && keys.PeerWGPub == st.wgPub
	m.mu.Unlock()
	if !ok {
		return
	}

	cfg := uapiMeshPeerPSK(keys.PeerWGPub, keys.PSK)
	err = dev.IpcSetOperation(bytes.NewReader(cfg))
	clear(cfg)
	if err != nil {
		m.scheduleRotateRetry(ctx, st, candKind, err)
		return
	}

	m.mu.Lock()
	if m.links[peerID] == st {
		st.epoch = nextEpoch
		st.nextRot = time.Now().Add(m.cfg.rotate)
	}
	m.mu.Unlock()
	m.log.Info("mesh PSK rotated", "peer", peerID, "kind", candKind)
}

func (m *meshManager) scheduleRotateRetry(ctx context.Context, st *meshPeerState, candKind string, err error) {
	if ctx.Err() != nil {
		return
	}
	m.log.Warn("mesh PSK rotation failed", "peer", st.deviceID, "kind", candKind, "err", err)
	m.mu.Lock()
	if m.links[st.deviceID] == st {
		st.nextRot = time.Now().Add(min(m.cfg.retry, m.cfg.rotate))
	}
	m.mu.Unlock()
}

func (m *meshManager) waitForHandshake(ctx context.Context, wgPub [32]byte, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		if hs, ok := m.peerHandshakes()[wgPub]; ok && !hs.IsZero() && time.Since(hs) < meshHandshakeFresh {
			return true
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return false
		}
		if !sleep(ctx, min(meshHandshakePollStep, rem)) {
			return false
		}
	}
}

func (m *meshManager) peerHandshakes() map[[32]byte]time.Time {
	dev := m.dev.Load()
	if dev == nil {
		return nil
	}
	// The dump holds the private key and every PSK: size the buffer for all peers so it never
	// reallocates, which would leave copies that the clear below does not reach.
	m.mu.Lock()
	n := len(m.links)
	m.mu.Unlock()
	var buf bytes.Buffer
	buf.Grow(1024 + 1024*n)
	if err := dev.IpcGetOperation(&buf); err != nil {
		clear(buf.Bytes())
		return nil
	}
	defer clear(buf.Bytes())
	return parseMeshHandshakes(buf.Bytes())
}

func (m *meshManager) refreshLive() {
	handshakes := m.peerHandshakes()
	now := time.Now()

	m.mu.Lock()
	addrs := make(map[netip.Addr]struct{}, len(m.links)*2)
	peers := 0
	for _, st := range m.links {
		if !st.installed {
			continue
		}
		hs, ok := handshakes[st.wgPub]
		if !ok || hs.IsZero() {
			continue
		}
		age := now.Sub(hs)
		if age < 0 {
			age = 0
		}
		if age >= meshHandshakeFresh {
			continue
		}
		st.liveAt = now
		added := false
		if st.tunnel4.IsValid() {
			addrs[st.tunnel4] = struct{}{}
			added = true
		}
		if st.tunnel6.IsValid() {
			addrs[st.tunnel6] = struct{}{}
			added = true
		}
		if added {
			peers++
		}
	}
	m.mu.Unlock()

	m.live.Store(&meshLiveState{addrs: addrs, peers: peers})
}

func (m *meshManager) removeWGPeer(pub [32]byte) {
	dev := m.dev.Load()
	if dev == nil {
		return
	}
	cfg := uapiMeshPeerRemove(pub)
	err := dev.IpcSetOperation(bytes.NewReader(cfg))
	clear(cfg)
	if err != nil {
		m.log.Debug("mesh WireGuard peer remove failed", "err", err)
	}
}

func meshProtectControl(protect protectFunc) func(string, string, syscall.RawConn) error {
	if protect == nil {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		var ok bool
		if err := c.Control(func(fd uintptr) { ok = protect(int(fd)) }); err != nil {
			return err
		}
		if !ok {
			return errors.New("mobile: VpnService.protect failed")
		}
		return nil
	}
}

func defaultMeshLocalAddrs() []netip.Addr {
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(ifAddrs))
	for _, a := range ifAddrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		default:
			continue
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, addr.Unmap())
		}
	}
	return out
}

func meshCandidateAddrAllowed(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return false
	}
	if tunneladdr.Prefix4.Contains(addr) || meshReserved6.Contains(addr) || meshSyntheticPrefix.Contains(addr) {
		return false
	}
	return true
}

func meshLocalCandidates(addrs []netip.Addr, port uint16) []api.MeshCandidate {
	if port == 0 || port == math.MaxUint16 {
		return nil
	}
	out := make([]api.MeshCandidate, 0, min(len(addrs), api.MaxMeshCandidates))
	seen := make(map[netip.Addr]struct{}, len(addrs))
	for _, raw := range addrs {
		if !raw.IsValid() || raw.Zone() != "" {
			continue
		}
		addr := raw.Unmap()
		// One address that is not private makes the Control Plane refuse the whole report.
		if !meshCandidateAddrAllowed(addr) || !meshPrivateAddr(addr) {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, api.MeshCandidate{
			Addr: netip.AddrPortFrom(addr, port).String(),
			Kind: api.MeshCandidateLAN,
		})
		if len(out) >= api.MaxMeshCandidates {
			break
		}
	}
	return out
}

// meshPrivatePrefixes are the only addresses a LAN candidate may have (the Control Plane
// enforces the same), so a peer cannot point direct-link attempts at arbitrary hosts.
var meshPrivatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

func meshPrivateAddr(addr netip.Addr) bool {
	return slices.ContainsFunc(meshPrivatePrefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// meshPublicCandidates reports whether public candidates are tried on this platform. Linux and
// Android send mesh sockets outside the tunnel per socket (mark, VpnService.protect); Windows
// would need a host-wide route to the peer's public address, which would also take every other
// application's traffic to that address out of the tunnel, so it uses LAN candidates only.
var meshPublicCandidates = runtime.GOOS != "windows"

func orderMeshCandidates(cands []api.MeshCandidate, allowLoopback bool) []meshCandidateTarget {
	var lan, pub []meshCandidateTarget
	seen := make(map[netip.AddrPort]struct{}, len(cands))
	for _, c := range cands {
		ap, err := netip.ParseAddrPort(c.Addr)
		if err != nil || !ap.IsValid() || ap.Port() == 0 || ap.Port() == math.MaxUint16 {
			continue
		}
		addr := ap.Addr()
		if addr.Zone() != "" {
			continue
		}
		addr = addr.Unmap()
		if !meshCandidateAddrAllowed(addr) && (!allowLoopback || !addr.IsLoopback()) {
			continue
		}
		if c.Kind == api.MeshCandidateLAN && !addr.IsLoopback() && !meshPrivateAddr(addr) {
			continue
		}
		if c.Kind == api.MeshCandidatePublic && !meshPublicCandidates {
			continue
		}
		norm := netip.AddrPortFrom(addr, ap.Port())
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		t := meshCandidateTarget{udp: norm, kind: c.Kind}
		switch c.Kind {
		case api.MeshCandidateLAN:
			lan = append(lan, t)
		case api.MeshCandidatePublic:
			pub = append(pub, t)
		}
	}
	return append(lan, pub...)
}

func newMeshLinkID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// parseTunnelAddr parses a tunnel IP address with or without a CIDR prefix length.
func parseTunnelAddr(s string) netip.Addr {
	if s == "" {
		return netip.Addr{}
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Unmap().WithZone("")
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().WithZone("")
	}
	return netip.Addr{}
}

// uapiMeshDevice builds the initial WireGuard UAPI configuration for the mesh device.
// The caller must clear the returned slice.
func uapiMeshDevice(key *wgKey, port uint16, fwmark uint32) []byte {
	var b bytes.Buffer
	b.Grow(128) // no reallocation: private key lives in one buffer
	priv := key.priv.Bytes()
	b.WriteString("private_key=")
	writeHex(&b, priv)
	clear(priv)
	b.WriteString("\nlisten_port=")
	b.WriteString(strconv.FormatUint(uint64(port), 10))
	b.WriteString("\n")
	if fwmark != 0 {
		// The kill switch and policy routing recognise the client's own sockets by this mark
		// (Linux). The UDP bind does not go through Platform.Protect outside Android.
		b.WriteString("fwmark=")
		b.WriteString(strconv.FormatUint(uint64(fwmark), 10))
		b.WriteString("\n")
	}
	return b.Bytes()
}

// uapiMeshPeerAdd builds the UAPI configuration for one direct-link peer. Allowed IPs are
// strictly limited to the peer's tunnel IPv4/32 and IPv6/128 (never 0.0.0.0/0 or ::/0).
// The caller must clear the returned slice.
func uapiMeshPeerAdd(pub [32]byte, psk [32]byte, ip4, ip6 netip.Addr, ep netip.AddrPort, keepalive int) []byte {
	var b bytes.Buffer
	b.Grow(512) // no reallocation: PSK lives in one buffer
	b.WriteString("public_key=")
	writeHex(&b, pub[:])
	b.WriteString("\npreshared_key=")
	writeHex(&b, psk[:])
	if ep.IsValid() {
		b.WriteString("\nendpoint=")
		b.WriteString(ep.String())
	}
	b.WriteString("\nreplace_allowed_ips=true\n")
	if ip4.IsValid() && ip4.Is4() {
		b.WriteString("allowed_ip=")
		b.WriteString(ip4.String())
		b.WriteString("/32\n")
	}
	if ip6.IsValid() && ip6.Is6() {
		b.WriteString("allowed_ip=")
		b.WriteString(ip6.String())
		b.WriteString("/128\n")
	}
	if keepalive > 0 {
		b.WriteString("persistent_keepalive_interval=")
		b.WriteString(strconv.Itoa(keepalive))
		b.WriteString("\n")
	}
	return b.Bytes()
}

// uapiMeshPeerPSK updates only the pre-shared key of an existing mesh WireGuard peer.
// The caller must clear the returned slice.
func uapiMeshPeerPSK(pub [32]byte, psk [32]byte) []byte {
	var b bytes.Buffer
	b.Grow(256) // no reallocation: PSK lives in one buffer
	b.WriteString("public_key=")
	writeHex(&b, pub[:])
	b.WriteString("\nupdate_only=true\npreshared_key=")
	writeHex(&b, psk[:])
	b.WriteString("\n")
	return b.Bytes()
}

func uapiMeshPeerRemove(pub [32]byte) []byte {
	var b bytes.Buffer
	b.Grow(128)
	b.WriteString("public_key=")
	writeHex(&b, pub[:])
	b.WriteString("\nremove=true\n")
	return b.Bytes()
}

func readMeshListenPort(dev *device.Device) (uint16, error) {
	var buf bytes.Buffer
	buf.Grow(256)
	if err := dev.IpcGetOperation(&buf); err != nil {
		clear(buf.Bytes())
		return 0, err
	}
	defer clear(buf.Bytes())
	for line := range bytes.Lines(buf.Bytes()) {
		k, v, ok := bytes.Cut(bytes.TrimSpace(line), []byte("="))
		if !ok || !bytes.Equal(k, []byte("listen_port")) {
			continue
		}
		p, err := strconv.ParseUint(string(v), 10, 16)
		if err != nil {
			return 0, err
		}
		return uint16(p), nil
	}
	return 0, errors.New("mesh: listen_port not found in UAPI output")
}

// parseMeshHandshakes extracts each peer's last handshake time from wireguard-go UAPI get
// output without copying private_key or preshared_key lines into strings.
func parseMeshHandshakes(uapi []byte) map[[32]byte]time.Time {
	out := make(map[[32]byte]time.Time)
	var cur [32]byte
	var hasKey bool
	var sec, nsec int64
	flush := func() {
		if hasKey && sec > 0 {
			out[cur] = time.Unix(sec, nsec)
		}
	}
	for line := range bytes.Lines(uapi) {
		line = bytes.TrimSpace(line)
		k, v, ok := bytes.Cut(line, []byte("="))
		if !ok {
			continue
		}
		switch {
		case bytes.Equal(k, []byte("public_key")):
			flush()
			hasKey = false
			sec, nsec = 0, 0
			if len(v) == 64 {
				var pub [32]byte
				if n, err := hex.Decode(pub[:], v); err == nil && n == 32 {
					cur = pub
					hasKey = true
				}
			}
		case bytes.Equal(k, []byte("last_handshake_time_sec")):
			if hasKey {
				sec, _ = strconv.ParseInt(string(v), 10, 64)
			}
		case bytes.Equal(k, []byte("last_handshake_time_nsec")):
			if hasKey {
				nsec, _ = strconv.ParseInt(string(v), 10, 64)
			}
		}
	}
	flush()
	return out
}
