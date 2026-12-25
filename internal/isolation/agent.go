package isolation

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

// Session and link limits (ADR-0059).
const (
	DefaultIdleTimeout = 5 * time.Minute
	DefaultMaxDuration = 60 * time.Minute
	DefaultSessions    = 2

	linkDialTimeout = 10 * time.Second
	minLinkBackoff  = time.Second
	maxLinkBackoff  = time.Minute
	linkStable      = 30 * time.Second
	linkReadIdle    = 15 * time.Second
	linkPingTimeout = 5 * time.Second
	edgeCallTimeout = 10 * time.Second
	signalTimeout   = 20 * time.Second
	cleanupTimeout  = 30 * time.Second
	watchTick       = 10 * time.Second
	listEvery       = 3 // watch ticks between container listings
	maxEventLine    = 4 << 10
)

// helperReasons are the end reasons a session helper may report; anything else is "error".
var helperReasons = map[string]bool{"viewer-closed": true, "error": true}

// agent runs the sessions of one node and its links to the Edges.
type agent struct {
	log         *slog.Logger
	rt          Runtime
	slots       int
	image       string
	ociRuntime  string
	seccomp     string
	sessionsDir string
	trustRoots  string // directory of <tenant>.pem inspection roots ("" none)
	memFree     func() (uint64, bool)
	idle        time.Duration
	maxDur      time.Duration
	tick        time.Duration
	now         func() time.Time
	version     string
	chromium    string
	chromiumAt  time.Time
	dial        func(ctx context.Context, e api.IsolationEdge) (net.Conn, error)

	mu       sync.Mutex
	links    map[string]*edgeLink // edge ID|addr
	sessions map[string]*session
	wg       sync.WaitGroup // links and start goroutines
	cleaning int            // session clean-ups in progress
	cleaned  *sync.Cond     // on mu: cleaning went down to zero
}

// edgeLink is the node link to one Edge.
type edgeLink struct {
	edge   api.IsolationEdge
	cancel context.CancelFunc

	mu sync.Mutex
	cc *http2.ClientConn //nolint:staticcheck // SA1019: http.Transport cannot wrap one already dialled and verified conn
}

func (l *edgeLink) conn() *http2.ClientConn { //nolint:staticcheck // SA1019: see edgeLink.cc
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cc
}

func (l *edgeLink) setConn(cc *http2.ClientConn) { //nolint:staticcheck // SA1019: see edgeLink.cc
	l.mu.Lock()
	l.cc = cc
	l.mu.Unlock()
}

// call sends one request on the link and returns the response (body open) or an error.
func (l *edgeLink) call(ctx context.Context, method, path string, body io.Reader, hdr http.Header) (*http.Response, error) {
	cc := l.conn()
	if cc == nil {
		return nil, errors.New("link down")
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://edge"+path, body)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	return cc.RoundTrip(req)
}

// post sends one JSON request and expects 2xx.
func (l *edgeLink) post(ctx context.Context, path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, edgeCallTimeout)
	defer cancel()
	resp, err := l.call(ctx, http.MethodPost, path, bytes.NewReader(b), http.Header{"Content-Type": {"application/json"}})
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s: %s", path, resp.Status)
	}
	return nil
}

// session is one running remote browser.
type session struct {
	id      string
	link    *edgeLink
	cmd     api.IsolationCommand
	started time.Time
	ctx     context.Context
	cancel  context.CancelFunc

	lastInput atomic.Int64 // unix nanoseconds
	running   atomic.Bool  // the container was started
	signaled  atomic.Bool
	media     atomic.Bool

	mu   sync.Mutex // held during set-up and clean-up
	sock *sessionSocket
}

func newAgent(log *slog.Logger, rt Runtime, slots int, stateDir string) *agent {
	a := &agent{
		log: log, rt: rt, slots: slots, sessionsDir: filepath.Join(stateDir, "sessions"),
		idle: DefaultIdleTimeout, maxDur: DefaultMaxDuration, tick: watchTick, now: time.Now, memFree: memAvailable,
		links: map[string]*edgeLink{}, sessions: map[string]*session{},
	}
	a.cleaned = sync.NewCond(&a.mu)
	return a
}

// prepare stops containers left by a previous run and resets the sessions directory.
func (a *agent) prepare(ctx context.Context) error {
	ids, err := a.rt.List(ctx)
	if err != nil {
		return fmt.Errorf("isolation: list containers: %w", err)
	}
	for _, id := range ids {
		if err := a.rt.Stop(ctx, id); err != nil {
			a.log.Warn("isolation: leftover container not removed", "session", id, "err", err)
		} else {
			a.log.Info("isolation: leftover container removed", "session", id)
		}
	}
	if err := os.RemoveAll(a.sessionsDir); err != nil {
		return err
	}
	if err := os.MkdirAll(a.sessionsDir, sessionsDirMode); err != nil {
		return err
	}
	return os.Chmod(a.sessionsDir, sessionsDirMode) //nolint:gosec // G302: 0700 directory
}

func (a *agent) hello() api.IsolationHello {
	a.mu.Lock()
	n := len(a.sessions)
	a.mu.Unlock()
	return api.IsolationHello{Slots: a.slots, Free: max(0, a.slots-n), Version: a.version,
		ChromiumVersion: a.chromium, ChromiumBuilt: a.chromiumAt}
}

// setEdges starts links to new Edges and stops links to Edges no longer listed.
func (a *agent) setEdges(ctx context.Context, edges []api.IsolationEdge) {
	want := map[string]api.IsolationEdge{}
	for _, e := range edges {
		if !pki.ValidID(e.EdgeID) {
			continue
		}
		if _, _, err := net.SplitHostPort(e.Addr); err != nil {
			a.log.Warn("isolation: edge address invalid", "edge", e.EdgeID)
			continue
		}
		want[e.EdgeID+"|"+e.Addr] = e
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, l := range a.links {
		if _, ok := want[k]; !ok {
			l.cancel()
			delete(a.links, k)
		}
	}
	for k, e := range want {
		if _, ok := a.links[k]; ok {
			continue
		}
		lctx, cancel := context.WithCancel(ctx)
		l := &edgeLink{edge: e, cancel: cancel}
		a.links[k] = l
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			a.runLink(lctx, l)
		}()
	}
}

// runLink keeps the link to one Edge, reconnecting with backoff and jitter.
func (a *agent) runLink(ctx context.Context, l *edgeLink) {
	lg := a.log.With("edge", l.edge.EdgeID)
	backoff := minLinkBackoff
	for ctx.Err() == nil {
		start := a.now()
		nc, err := a.dial(ctx, l.edge)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			lg.Warn("isolation: edge link failed", "err", err, "retryIn", backoff.String())
		} else {
			lg.Info("isolation: edge link up")
			err = a.serveLink(ctx, l, nc)
			a.linkGone(ctx, l)
			if ctx.Err() != nil {
				return
			}
			if a.now().Sub(start) >= linkStable {
				backoff = minLinkBackoff
			}
			lg.Info("isolation: edge link down", "err", err, "retryIn", backoff.String())
		}
		wait := backoff/2 + rand.N(backoff/2+1) //nolint:gosec // G404: reconnect jitter
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		backoff = min(2*backoff, maxLinkBackoff)
	}
}

// serveLink attaches on nc and runs the Edge's commands until the link ends.
func (a *agent) serveLink(ctx context.Context, l *edgeLink, nc net.Conn) error {
	defer nc.Close()
	tr := &http2.Transport{ReadIdleTimeout: linkReadIdle, PingTimeout: linkPingTimeout} //nolint:staticcheck // SA1019: see edgeLink.cc
	cc, err := tr.NewClientConn(nc)                                                     //nolint:staticcheck // SA1019: see edgeLink.cc
	if err != nil {
		return err
	}
	defer func() { _ = cc.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = cc.Close() })
	defer stop()
	l.setConn(cc)
	defer l.setConn(nil)
	b, _ := json.Marshal(a.hello())
	resp, err := l.call(ctx, http.MethodPost, "/v1/isolation/attach", bytes.NewReader(b), http.Header{"Content-Type": {"application/json"}})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("attach: %s", resp.Status)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 1<<40))
	for {
		var c api.IsolationCommand
		if err := dec.Decode(&c); err != nil {
			return err
		}
		switch c.Op {
		case "start":
			a.wg.Add(1)
			go func() {
				defer a.wg.Done()
				a.start(ctx, l, c)
			}()
		case "stop":
			a.end(ctx, c.SessionID, "stopped", true)
		}
	}
}

// linkGone ends the sessions served through l: their media and egress went with it.
func (a *agent) linkGone(ctx context.Context, l *edgeLink) {
	a.mu.Lock()
	var ids []string
	for id, s := range a.sessions {
		if s.link == l {
			ids = append(ids, id)
		}
	}
	a.mu.Unlock()
	for _, id := range ids {
		a.end(ctx, id, "error", false)
	}
}

// start runs one session: socket, container, then the helper's signal stream answers.
func (a *agent) start(ctx context.Context, l *edgeLink, c api.IsolationCommand) {
	if !validSessionID(c.SessionID) {
		a.log.Warn("isolation: start with an invalid session id")
		return
	}
	now := a.now()
	sctx, cancel := context.WithCancel(ctx)
	s := &session{id: c.SessionID, link: l, cmd: c, started: now, ctx: sctx, cancel: cancel}
	s.lastInput.Store(now.UnixNano())
	a.mu.Lock()
	_, dup := a.sessions[s.id]
	full := len(a.sessions) >= a.slots
	lowMem := false
	if !dup && !full {
		if avail, ok := a.memFree(); ok && avail < sessionMemoryBytes {
			full, lowMem = true, true
		}
	}
	if !dup && !full {
		a.sessions[s.id] = s
	}
	a.mu.Unlock()
	if dup {
		cancel()
		return
	}
	if full {
		cancel()
		if lowMem {
			a.log.Warn("isolation: session refused, less than 1 GB of memory available", "session", s.id)
		} else {
			a.log.Info("isolation: session refused, no free slot", "session", s.id)
		}
		_ = l.post(ctx, "/v1/isolation/sessions/"+s.id+"/ended", api.IsolationEnded{Reason: "error"})
		a.reportCapacity(ctx)
		return
	}
	a.reportCapacity(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if sctx.Err() != nil {
		return // stopped before set-up
	}
	sock, err := listenSession(sctx, filepath.Join(a.sessionsDir, s.id))
	if err != nil {
		a.log.Warn("isolation: session socket", "session", s.id, "err", err)
		a.end(ctx, s.id, "error", true)
		return
	}
	s.sock = sock
	if err := installTrustRoot(c.InspectionRoot, a.trustRoots, c.Tenant, sock.dir); err != nil {
		// The session still starts: plain HTTP works, HTTPS shows a certificate error.
		a.log.Warn("isolation: HTTPS will fail in this session", "session", s.id, "tenant", c.Tenant, "err", err)
	}
	go sock.serve(sctx, &sessionStreams{a: a, s: s})
	_, err = a.rt.Start(sctx, SessionSpec{ID: s.id, SocketDir: sock.dir, Image: a.image, Runtime: a.ociRuntime,
		Seccomp: a.seccomp, Width: c.Width, Height: c.Height})
	if err != nil {
		a.log.Warn("isolation: container start failed", "session", s.id, "err", err)
		a.end(ctx, s.id, "error", true)
		return
	}
	s.running.Store(true)
	a.log.Info("isolation: session started", "session", s.id, "edge", l.edge.EdgeID)
}

// end ends session id once: the container and socket go, the Edge is told when tell is set.
func (a *agent) end(ctx context.Context, id, reason string, tell bool) {
	a.mu.Lock()
	s, ok := a.sessions[id]
	if ok {
		delete(a.sessions, id)
		a.cleaning++
	}
	a.mu.Unlock()
	if !ok {
		return
	}
	s.cancel()
	go func() {
		defer a.cleanupDone()
		a.cleanup(ctx, s, reason, tell)
	}()
}

func (a *agent) cleanupDone() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cleaning--
	if a.cleaning == 0 {
		a.cleaned.Broadcast()
	}
}

// waitCleanups waits until no clean-up is in progress. It is not a sync.WaitGroup, because
// a link that goes down can end a session while closeAll already waits.
func (a *agent) waitCleanups() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for a.cleaning > 0 {
		a.cleaned.Wait()
	}
}

// cleanup runs even when ctx is cancelled (the agent is stopping): it only takes its values.
func (a *agent) cleanup(ctx context.Context, s *session, reason string, tell bool) {
	s.mu.Lock() // waits for a set-up in progress
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if err := a.rt.Stop(ctx, s.id); err != nil {
		a.log.Warn("isolation: container not removed", "session", s.id, "err", err)
	}
	if s.sock != nil {
		if err := s.sock.close(); err != nil {
			a.log.Warn("isolation: session directory not removed", "session", s.id, "err", err)
		}
	}
	if tell {
		if err := s.link.post(ctx, "/v1/isolation/sessions/"+s.id+"/ended", api.IsolationEnded{Reason: reason}); err != nil {
			a.log.Debug("isolation: end not reported", "session", s.id, "err", err)
		}
	}
	a.reportCapacity(ctx)
	a.log.Info("isolation: session ended", "session", s.id, "reason", reason, "duration", a.now().Sub(s.started).Round(time.Second).String())
}

// reportCapacity sends the node's free slots to every attached Edge.
func (a *agent) reportCapacity(ctx context.Context) {
	h := a.hello()
	a.mu.Lock()
	links := make([]*edgeLink, 0, len(a.links))
	for _, l := range a.links {
		links = append(links, l)
	}
	a.mu.Unlock()
	for _, l := range links {
		if l.conn() == nil {
			continue
		}
		if err := l.post(ctx, "/v1/isolation/capacity", h); err != nil {
			a.log.Debug("isolation: capacity not reported", "edge", l.edge.EdgeID, "err", err)
		}
	}
}

// watch ends idle, too long and crashed sessions until ctx ends.
func (a *agent) watch(ctx context.Context) {
	t := time.NewTicker(a.tick)
	defer t.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.check(ctx, n%listEvery == 0)
	}
}

func (a *agent) check(ctx context.Context, list bool) {
	now := a.now()
	type ending struct{ id, reason string }
	var ends []ending
	var running map[string]bool
	if list {
		ids, err := a.rt.List(ctx)
		if err == nil {
			running = make(map[string]bool, len(ids))
			for _, id := range ids {
				running[id] = true
			}
		}
	}
	a.mu.Lock()
	for id, s := range a.sessions {
		switch {
		case now.Sub(s.started) >= a.maxDur:
			ends = append(ends, ending{id, "max-duration"})
		case now.Sub(time.Unix(0, s.lastInput.Load())) >= a.idle:
			ends = append(ends, ending{id, "idle"})
		case running != nil && s.running.Load() && !running[id]:
			ends = append(ends, ending{id, "error"})
			if !s.signaled.Load() {
				a.log.Warn("isolation: session container exited before it reached the node", "session", id, "hint", exitHint(a.ociRuntime))
			}
		}
	}
	a.mu.Unlock()
	for _, e := range ends {
		a.end(ctx, e.id, e.reason, true)
	}
}

// exitHint says what to check when a session container exits without opening its signal
// stream, the first thing the helper does over the agent socket.
func exitHint(ociRuntime string) string {
	if ociRuntime == "runsc" {
		return "gVisor refuses host Unix sockets by default: add --host-uds=open to the runsc runtime (runsc install -- --host-uds=open, then restart Docker)"
	}
	return "the helper could not start or reach the agent socket: run make isolation-smoke with the session image"
}

// closeAll ends every session (telling the Edges while the links are up), then closes the
// links and waits for everything.
func (a *agent) closeAll(ctx context.Context) {
	a.mu.Lock()
	ids := make([]string, 0, len(a.sessions))
	for id := range a.sessions {
		ids = append(ids, id)
	}
	a.mu.Unlock()
	for _, id := range ids {
		a.end(ctx, id, "stopped", true)
	}
	a.waitCleanups()
	a.mu.Lock()
	for k, l := range a.links {
		l.cancel()
		delete(a.links, k)
	}
	a.mu.Unlock()
	a.wg.Wait()
	a.waitCleanups()
}

// sessionStreams serves the helper's streams of one session.
type sessionStreams struct {
	a *agent
	s *session
}

func (ss *sessionStreams) stream(ctx context.Context, h streamHeader, c net.Conn) {
	s := ss.s
	switch h.Kind {
	case kindSignal:
		if s.signaled.CompareAndSwap(false, true) {
			ss.signal(ctx, c)
		}
	case kindMedia:
		if s.media.CompareAndSwap(false, true) {
			ss.relay(ctx, c, http.MethodPost, "/v1/isolation/sessions/"+s.id+"/media", "")
		}
	case kindProxy:
		ss.relay(ctx, c, http.MethodConnect, "", h.Target)
	case kindEvent:
		ss.events(ctx, c)
	}
}

// signal gives the helper the viewer's offer and posts its answer to the Edge.
func (ss *sessionStreams) signal(ctx context.Context, c net.Conn) {
	s := ss.s
	_ = c.SetDeadline(time.Now().Add(signalTimeout))
	b, _ := json.Marshal(signalRequest{URL: s.cmd.URL, Offer: s.cmd.Offer, Candidate: s.cmd.Candidate, Width: s.cmd.Width, Height: s.cmd.Height})
	if _, err := c.Write(append(b, '\n')); err != nil {
		return
	}
	var reply signalReply
	bc, ok := c.(*bufferedConn)
	if !ok || readLine(bc.r, maxSignalLine, &reply) != nil || reply.Answer == "" {
		ss.a.log.Warn("isolation: no answer from the session", "session", s.id)
		ss.a.end(ctx, s.id, "error", true)
		return
	}
	if err := s.link.post(ctx, "/v1/isolation/sessions/"+s.id+"/answer", api.IsolationAnswer{SDP: reply.Answer}); err != nil {
		ss.a.log.Warn("isolation: answer not delivered", "session", s.id, "err", err)
		ss.a.end(ctx, s.id, "error", true)
	}
}

// relayBody is the request body of a relayed stream. The HTTP/2 transport closes it as soon as
// the Edge ends the stream, while the last bytes for the helper may still be on their way: Close
// only stops the reads. The session socket closes the connection when relay returns.
type relayBody struct{ c net.Conn }

func (b relayBody) Read(p []byte) (int, error) { return b.c.Read(p) }
func (b relayBody) Close() error               { return b.c.SetReadDeadline(time.Unix(1, 0)) }

// relay joins c to one stream on the link: the media stream, or a CONNECT for the browser's
// egress. It returns when either side ends.
func (ss *sessionStreams) relay(ctx context.Context, c net.Conn, method, path, target string) {
	s := ss.s
	hdr := http.Header{}
	var req *http.Request
	cc := s.link.conn()
	if cc == nil {
		return
	}
	var err error
	if method == http.MethodConnect {
		req, err = http.NewRequestWithContext(ctx, method, "", relayBody{c})
		if err == nil {
			req.URL = &url.URL{Host: target}
			req.Host = target
			hdr.Set(api.IsolationSessionHeader, s.id)
		}
	} else {
		req, err = http.NewRequestWithContext(ctx, method, "https://edge"+path, relayBody{c})
	}
	if err != nil {
		return
	}
	req.Header = hdr
	resp, err := cc.RoundTrip(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	_, _ = io.Copy(c, resp.Body)
}

// events reads input heartbeats and the helper's end.
func (ss *sessionStreams) events(ctx context.Context, c net.Conn) {
	s := ss.s
	bc, ok := c.(*bufferedConn)
	if !ok {
		return
	}
	for {
		var ev event
		if err := readLine(bc.r, maxEventLine, &ev); err != nil {
			return
		}
		if ev.Input {
			s.lastInput.Store(ss.a.now().UnixNano())
		}
		if ev.Ended != "" {
			reason := ev.Ended
			if !helperReasons[reason] {
				reason = "error"
			}
			ss.a.end(ctx, s.id, reason, true)
			return
		}
	}
}

// edgeDialer returns the dialer of node links: TLS 1.3 with X25519MLKEM768 only, ALPN
// api.IsolationALPN, the node certificate, and the Edge's identity checked in the handshake.
func edgeDialer(root *x509.CertPool, getCert func() *tls.Certificate) func(ctx context.Context, e api.IsolationEdge) (net.Conn, error) {
	return func(ctx context.Context, e api.IsolationEdge) (net.Conn, error) {
		host, _, err := net.SplitHostPort(e.Addr)
		if err != nil {
			return nil, err
		}
		cfg := pqsession.Harden(&tls.Config{
			RootCAs:    root,
			ServerName: host,
			NextProtos: []string{api.IsolationALPN},
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if c := getCert(); c != nil {
					return c, nil
				}
				return nil, errors.New("isolation: no certificate")
			},
			VerifyConnection: pki.ExpectServer(pki.ServerEdge, e.EdgeID),
		})
		d := &net.Dialer{Timeout: linkDialTimeout, KeepAlive: 30 * time.Second}
		raw, err := d.DialContext(ctx, "tcp", e.Addr)
		if err != nil {
			return nil, err
		}
		tc := tls.Client(raw, cfg)
		hctx, cancel := context.WithTimeout(ctx, linkDialTimeout)
		defer cancel()
		if err := tc.HandshakeContext(hctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		cs := tc.ConnectionState()
		if err := pqsession.CheckPostQuantum(cs); err != nil {
			_ = tc.Close()
			return nil, err
		}
		if cs.NegotiatedProtocol != api.IsolationALPN {
			_ = tc.Close()
			return nil, fmt.Errorf("isolation: edge negotiated ALPN %q, want %q", cs.NegotiatedProtocol, api.IsolationALPN)
		}
		return tc, nil
	}
}
