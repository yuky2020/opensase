package edge

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

// Isolation node link (ADR-0059). Nodes dial the broker listener with ALPN IsolationALPN and
// are HTTP/2 clients; the Edge serves each link with http2.Server.ServeConn. The attach stream
// carries start and stop commands; the node answers, streams media and reports the end of a
// session through the other endpoints.

const (
	defaultAnswerTimeout = 20 * time.Second
	fairnessWindow       = 60 * time.Second
	maxIsolationNodes    = 256
	maxNodeBody          = 64 << 10
	nodeCmdQueue         = 64
	// Per device (T31): one session waiting for its answer and two open at most.
	maxDevicePending  = 1
	maxDeviceSessions = 2
)

var (
	errNoCapacity    = errors.New("isolation: no capacity")
	errDeviceLimit   = errors.New("isolation: too many sessions for the device")
	errAnswerTimeout = errors.New("isolation: the node did not answer in time")
)

// endReasons are the reasons a node may report in IsolationEnded.
var endReasons = map[string]bool{"idle": true, "max-duration": true, "viewer-closed": true, "stopped": true, "error": true}

type isoNode struct {
	id, serial string
	staleSince time.Time // guarded by hub.mu (ST-10, like connectors)
	hello      api.IsolationHello
	pending    int  // starts sent since the last hello (the node's Free does not count them yet)
	attached   bool // an attach stream is open
	converting int  // safe copies being made (ADR-0073)
	cmds       chan api.IsolationCommand
	sessions   map[string]*isoSession
	nc         net.Conn
	done       chan struct{}
	once       sync.Once
}

func (n *isoNode) close() {
	n.once.Do(func() {
		close(n.done)
		_ = n.nc.Close()
	})
}

func (n *isoNode) free() int { return n.hello.Free - n.pending }

type isoSession struct {
	id, tenant, deviceID, rule, host string
	device                           netip.Addr
	node                             *isoNode
	answer                           chan string
	start                            time.Time
	answered                         bool // guarded by the hub's mu
}

type isolationHub struct {
	log           *slog.Logger
	relay         *mediaRelay
	answerTimeout time.Duration
	now           func() time.Time
	onEnd         func(s *isoSession, reason string) // flow record; called once per session
	// egress serves a session's CONNECT (the Edge's web path); nil refuses them.
	egress func(ctx context.Context, s *isoSession, host string, port uint16, w http.ResponseWriter, r *http.Request)

	mu       sync.Mutex
	allowed  map[string]api.EdgeIsolationNode
	nodes    map[string]*isoNode
	sessions map[string]*isoSession
	refused  map[string]time.Time // tenant -> last refusal (fairness)

	// Safe copies (ADR-0073).
	convertTimeout time.Duration
	converting     int
	conversions    map[string]*conversion // waiting for their node to ask for the file
	convDevices    map[string]bool        // tenant and device with a conversion running
}

func newIsolationHub(log *slog.Logger, relay *mediaRelay) *isolationHub {
	return &isolationHub{
		log: log, relay: relay, answerTimeout: defaultAnswerTimeout, now: time.Now,
		allowed: map[string]api.EdgeIsolationNode{}, nodes: map[string]*isoNode{},
		sessions: map[string]*isoSession{}, refused: map[string]time.Time{},
		convertTimeout: conversionTimeout, conversions: map[string]*conversion{}, convDevices: map[string]bool{},
	}
}

// setAllowed installs the node list of a fresh peer feed. Nodes that left it lose their link;
// a link whose certificate was superseded is dropped once that lasts longer than grace.
func (h *isolationHub) setAllowed(list []api.EdgeIsolationNode, grace time.Duration) {
	now := time.Now()
	m := make(map[string]api.EdgeIsolationNode, len(list))
	for _, n := range list {
		if pki.ValidID(n.NodeID) {
			m[n.NodeID] = n
		}
	}
	h.mu.Lock()
	h.allowed = m
	var drop []*isoNode
	for _, n := range h.nodes {
		a, ok := m[n.id]
		if ok && a.CertSerial != n.serial {
			if n.staleSince.IsZero() {
				n.staleSince = now
			} else if now.Sub(n.staleSince) > grace {
				ok = false
			}
		} else {
			n.staleSince = time.Time{}
		}
		if !ok {
			drop = append(drop, n)
		}
	}
	h.mu.Unlock()
	for _, n := range drop {
		h.log.Info("isolation node dropped: no longer in peer feed", "node", n.id)
		n.close()
	}
}

func (h *isolationHub) isAllowed(id, serial string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	a, ok := h.allowed[id]
	return ok && a.CertSerial != "" && a.CertSerial == serial
}

// admit runs the handshake and checks PQ TLS, the ALPN and the certificate kind.
func (h *isolationHub) admit(ctx context.Context, tc *tls.Conn, root *x509.Certificate) (pki.Identity, error) {
	hctx, cancel := context.WithTimeout(ctx, brokerHandshakeTimeout)
	err := tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		return pki.Identity{}, fmt.Errorf("handshake: %w", err)
	}
	cs := tc.ConnectionState()
	if err := pqsession.CheckPostQuantum(cs); err != nil {
		return pki.Identity{}, err
	}
	if cs.NegotiatedProtocol != api.IsolationALPN {
		return pki.Identity{}, fmt.Errorf("ALPN %q, want %q", cs.NegotiatedProtocol, api.IsolationALPN)
	}
	id, err := pki.VerifyPeerChains(cs.VerifiedChains, root)
	if err != nil {
		return pki.Identity{}, err
	}
	if id.Kind != pki.PeerIsolationNode {
		return pki.Identity{}, fmt.Errorf("%s certificate on the isolation link", id.Kind)
	}
	return id, nil
}

// serveNode registers an admitted link and serves it until it closes. A node has at most one
// link: a new one replaces the old.
func (h *isolationHub) serveNode(ctx context.Context, nc net.Conn, id, serial string, notAfter time.Time) {
	n := &isoNode{id: id, serial: serial, cmds: make(chan api.IsolationCommand, nodeCmdQueue),
		sessions: map[string]*isoSession{}, nc: nc, done: make(chan struct{})}
	h.mu.Lock()
	a, ok := h.allowed[id]
	if !ok || a.CertSerial != serial || (h.nodes[id] == nil && len(h.nodes) >= maxIsolationNodes) {
		h.mu.Unlock()
		_ = nc.Close()
		h.log.Info("isolation node refused: revoked during setup or too many nodes", "node", id)
		return
	}
	old := h.nodes[id]
	h.nodes[id] = n
	h.mu.Unlock()
	if old != nil {
		old.close()
	}
	expiry := time.AfterFunc(time.Until(notAfter), n.close)
	defer expiry.Stop()
	go func() {
		select {
		case <-ctx.Done():
			n.close()
		case <-n.done:
		}
	}()
	h.log.Info("isolation node connected", "node", id)
	srv := &http2.Server{ReadIdleTimeout: brokerReadIdle, PingTimeout: brokerPingTimeout} //nolint:staticcheck // SA1019: http.Server cannot serve one already accepted and verified conn
	srv.ServeConn(nc, &http2.ServeConnOpts{Context: ctx, Handler: h.nodeHandler(n)})      //nolint:staticcheck // SA1019: see above
	n.close()
	h.nodeGone(n)
	h.log.Info("isolation node disconnected", "node", id)
}

// nodeGone ends the sessions of a node whose link is gone.
func (h *isolationHub) nodeGone(n *isoNode) {
	h.mu.Lock()
	if h.nodes[n.id] == n {
		delete(h.nodes, n.id)
	}
	ids := make([]string, 0, len(n.sessions))
	for id := range n.sessions {
		ids = append(ids, id)
	}
	h.mu.Unlock()
	for _, id := range ids {
		h.end(id, "node-lost", false)
	}
}

func (h *isolationHub) attached(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := h.nodes[id]
	return n != nil && n.attached
}

// start dispatches a session to the least loaded node and waits for its SDP answer. It returns
// the session ID and the answer.
func (h *isolationHub) start(ctx context.Context, cmd api.IsolationCommand, device netip.Addr, rule, host string) (string, string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	id := hex.EncodeToString(b[:])
	now := h.now()
	h.mu.Lock()
	if h.deviceLimitLocked(cmd.Tenant, cmd.DeviceID, device) {
		h.mu.Unlock()
		return "", "", errDeviceLimit
	}
	n := h.pickLocked(cmd.Tenant, now)
	if n == nil {
		h.refused[cmd.Tenant] = now
		h.mu.Unlock()
		return "", "", errNoCapacity
	}
	port, err := h.relay.open(id, device)
	if err != nil {
		h.refused[cmd.Tenant] = now
		h.mu.Unlock()
		return "", "", errNoCapacity
	}
	s := &isoSession{id: id, tenant: cmd.Tenant, deviceID: cmd.DeviceID, rule: rule, host: host, device: device,
		node: n, answer: make(chan string, 1), start: now}
	h.sessions[id] = s
	n.sessions[id] = s
	n.pending++
	cmd.Op, cmd.SessionID, cmd.Reason = "start", id, ""
	cmd.Candidate = netip.AddrPortFrom(h.relay.addr, port).String()
	h.mu.Unlock()
	if !n.send(cmd) {
		h.end(id, "error", false)
		return "", "", errNoCapacity
	}
	t := time.NewTimer(h.answerTimeout)
	defer t.Stop()
	select {
	case a := <-s.answer:
		h.mu.Lock()
		s.answered = true
		h.mu.Unlock()
		return id, a, nil
	case <-t.C:
		h.end(id, "answer-timeout", true)
		return id, "", errAnswerTimeout
	case <-n.done:
		return id, "", errNoCapacity
	case <-ctx.Done():
		h.end(id, "viewer-closed", true)
		return id, "", ctx.Err()
	}
}

// deviceLimitLocked reports whether the device already has a session waiting for its answer
// or the most sessions it may hold. A device is its tenant and device ID, or its tunnel
// address when the command has no device ID.
func (h *isolationHub) deviceLimitLocked(tenant, deviceID string, addr netip.Addr) bool {
	pending, open := 0, 0
	for _, s := range h.sessions {
		same := s.tenant == tenant && s.deviceID == deviceID
		if deviceID == "" {
			same = s.device == addr
		}
		if !same {
			continue
		}
		open++
		if !s.answered {
			pending++
		}
	}
	return pending >= maxDevicePending || open >= maxDeviceSessions
}

// pickLocked returns the node with the most free slots, or nil when none has one or the tenant
// already holds its fair share while another tenant was refused recently.
func (h *isolationHub) pickLocked(tenant string, now time.Time) *isoNode {
	var best *isoNode
	total := 0
	for _, n := range h.nodes {
		if !n.attached {
			continue
		}
		total += n.hello.Slots
		if n.free() > 0 && (best == nil || n.free() > best.free()) {
			best = n
		}
	}
	if best == nil {
		return nil
	}
	tenants := map[string]bool{tenant: true}
	held := 0
	for _, s := range h.sessions {
		tenants[s.tenant] = true
		if s.tenant == tenant {
			held++
		}
	}
	contended := false
	for t, at := range h.refused {
		if now.Sub(at) > fairnessWindow {
			delete(h.refused, t)
			continue
		}
		if t != tenant {
			tenants[t] = true
			contended = true
		}
	}
	if contended && held >= max(1, total/len(tenants)) {
		return nil
	}
	return best
}

func (n *isoNode) send(c api.IsolationCommand) bool {
	select {
	case n.cmds <- c:
		return true
	case <-n.done:
		return false
	default:
		return false // queue full: the node is not reading its commands
	}
}

// stop ends a session at the Edge's initiative (the node is told).
func (h *isolationHub) stop(id, reason string) { h.end(id, reason, true) }

// end removes a session, frees its relay port, tells the node when tell is set and records it.
func (h *isolationHub) end(id, reason string, tell bool) {
	h.mu.Lock()
	s, ok := h.sessions[id]
	if ok {
		delete(h.sessions, id)
		delete(s.node.sessions, id)
	}
	h.mu.Unlock()
	if !ok {
		return
	}
	h.relay.close(id)
	if tell {
		s.node.send(api.IsolationCommand{Op: "stop", SessionID: id, Reason: reason})
	}
	if h.onEnd != nil {
		h.onEnd(s, reason)
	}
}

// owned returns the session id when it belongs to the device.
func (h *isolationHub) owned(id, deviceID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[id]
	return ok && s.deviceID == deviceID
}

// sessionOf returns the session id when it belongs to the device and was opened on host.
func (h *isolationHub) sessionOf(id, deviceID, host string) *isoSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s := h.sessions[id]; s != nil && s.deviceID == deviceID && s.host == host {
		return s
	}
	return nil
}

func (h *isolationHub) live(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[id] != nil
}

// lockConversion allows one conversion at a time per device.
func (h *isolationHub) lockConversion(s *isoSession) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := s.tenant + "\x00" + s.deviceID
	if h.convDevices[k] {
		return false
	}
	h.convDevices[k] = true
	return true
}

func (h *isolationHub) unlockConversion(s *isoSession) {
	h.mu.Lock()
	delete(h.convDevices, s.tenant+"\x00"+s.deviceID)
	h.mu.Unlock()
}

// reap ends the sessions of devices that are no longer connected to this Edge.
func (h *isolationHub) reap(alive func(deviceID string) bool) {
	h.mu.Lock()
	var gone []string
	for id, s := range h.sessions {
		if !alive(s.deviceID) {
			gone = append(gone, id)
		}
	}
	h.mu.Unlock()
	for _, id := range gone {
		h.stop(id, "device-disconnected")
	}
}

func (h *isolationHub) sessionCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.sessions)
}

// reports returns the state of the attached nodes and this Edge's sessions per tenant.
func (h *isolationHub) reports() []api.EdgeIsolationReport {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]api.EdgeIsolationReport, 0, len(h.nodes))
	for _, n := range h.nodes {
		if !n.attached {
			continue
		}
		r := api.EdgeIsolationReport{NodeID: n.id, Slots: n.hello.Slots, InUse: max(0, n.hello.Slots-n.free()),
			Version: n.hello.Version, ChromiumVersion: n.hello.ChromiumVersion, ChromiumBuilt: n.hello.ChromiumBuilt, Convert: n.hello.Convert}
		for _, s := range n.sessions {
			if r.PerTenant == nil {
				r.PerTenant = map[string]int{}
			}
			r.PerTenant[s.tenant]++
		}
		out = append(out, r)
	}
	return out
}

func (h *isolationHub) closeAll() {
	h.mu.Lock()
	nodes := make([]*isoNode, 0, len(h.nodes))
	for _, n := range h.nodes {
		nodes = append(nodes, n)
	}
	h.mu.Unlock()
	for _, n := range nodes {
		n.close()
	}
}

// nodeSession returns the session id when it belongs to node n.
func (h *isolationHub) nodeSession(n *isoNode, id string) *isoSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	return n.sessions[id]
}

func (h *isolationHub) nodeHandler(n *isoNode) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			h.serveConnect(n, w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		switch {
		case r.URL.Path == "/v1/isolation/attach":
			h.serveAttach(n, w, r)
		case r.URL.Path == "/v1/isolation/capacity":
			var hello api.IsolationHello
			if !decodeNode(w, r, &hello) {
				return
			}
			h.setHello(n, hello, false)
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(r.URL.Path, "/v1/isolation/conversions/"):
			h.serveConversion(n, strings.TrimPrefix(r.URL.Path, "/v1/isolation/conversions/"), w, r)
		case strings.HasPrefix(r.URL.Path, "/v1/isolation/sessions/"):
			id, op, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/isolation/sessions/"), "/")
			s := h.nodeSession(n, id)
			if s == nil {
				http.Error(w, "no such session", http.StatusNotFound)
				return
			}
			h.serveSession(s, op, w, r)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	})
}

func decodeNode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxNodeBody)).Decode(v); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}

func (h *isolationHub) setHello(n *isoNode, hello api.IsolationHello, attach bool) {
	hello.Slots = max(0, min(hello.Slots, 4096))
	hello.Free = max(0, min(hello.Free, hello.Slots))
	h.mu.Lock()
	n.hello = hello
	n.pending = 0
	if attach {
		n.attached = true
	}
	h.mu.Unlock()
}

// serveAttach holds the command stream: one JSON line per command.
func (h *isolationHub) serveAttach(n *isoNode, w http.ResponseWriter, r *http.Request) {
	var hello api.IsolationHello
	if !decodeNode(w, r, &hello) {
		return
	}
	h.mu.Lock()
	busy := n.attached
	h.mu.Unlock()
	if busy {
		http.Error(w, "already attached", http.StatusConflict)
		return
	}
	h.setHello(n, hello, true)
	defer func() {
		h.mu.Lock()
		n.attached = false
		h.mu.Unlock()
		n.close() // the link is useless without its command stream
	}()
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	enc := json.NewEncoder(w)
	for {
		select {
		case c := <-n.cmds:
			if enc.Encode(c) != nil || rc.Flush() != nil {
				return
			}
		case <-r.Context().Done():
			return
		case <-n.done:
			return
		}
	}
}

func (h *isolationHub) serveSession(s *isoSession, op string, w http.ResponseWriter, r *http.Request) {
	switch op {
	case "answer":
		var a api.IsolationAnswer
		if !decodeNode(w, r, &a) {
			return
		}
		select {
		case s.answer <- a.SDP:
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "already answered", http.StatusConflict)
		}
	case "ended":
		var e api.IsolationEnded
		if !decodeNode(w, r, &e) {
			return
		}
		reason := e.Reason
		if !endReasons[reason] {
			reason = "error"
		}
		h.end(s.id, reason, false)
		w.WriteHeader(http.StatusNoContent)
	case "media":
		st := &h2Stream{r: r.Body, w: w, rc: http.NewResponseController(w)}
		defer func() { _ = st.Close() }() // no write may reach w after the handler returns
		w.WriteHeader(http.StatusOK)
		_ = st.rc.Flush()
		done, err := h.relay.attach(s.id, st)
		if err != nil {
			return
		}
		select {
		case <-done:
		case <-r.Context().Done():
		}
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// h2Stream is a full-duplex HTTP/2 request/response pair as an io.ReadWriteCloser. Writes
// after Close are refused, so nothing writes to the ResponseWriter once the handler is gone.
type h2Stream struct {
	r      io.ReadCloser
	w      io.Writer
	rc     *http.ResponseController
	mu     sync.Mutex
	closed bool
}

func (s *h2Stream) Read(p []byte) (int, error) { return s.r.Read(p) }

func (s *h2Stream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, net.ErrClosed
	}
	n, err := s.w.Write(p)
	if err == nil {
		err = s.rc.Flush()
	}
	return n, err
}

func (s *h2Stream) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return s.r.Close()
}
