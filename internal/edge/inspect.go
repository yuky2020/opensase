package edge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/dlp"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/peek"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/safesearch"
)

// TLS inspection (ADR-0018). With -inspect-listen, the kernel REDIRECTs tunnel TCP to ports
// 80 and 443 to this listener. For each connection the Edge reads the ClientHello or request
// head and then either
//   - splices the bytes to the original destination unchanged (inspection off for the
//     device's tenant, a bypassed host, no SNI, not TLS or HTTP), or
//   - terminates TLS with a certificate for the SNI issued by the Edge's inspection
//     intermediate of the tenant, opens its own verified TLS connection to the original
//     destination and proxies HTTP/1.1 requests, applying the web rules and headers of the
//     device's policy to each one. Plain HTTP is proxied the same way when the policy has
//     web rules.
//
// The browser-facing and server-facing TLS cannot use pqsession.Harden: they talk to
// arbitrary browsers and servers. Both still prefer X25519MLKEM768 (Go's default).

// Inspection limits.
const (
	inspectPeekTimeout = 10 * time.Second
	inspectIdle        = 5 * time.Minute
	inspectDialTimeout = 10 * time.Second
	maxInspectFlows    = 4096
	leafValidity       = 24 * time.Hour
	maxLeafCache       = 4096
	caRetryAfter       = 30 * time.Second
)

// Web decision rule IDs of the inspection path.
const (
	ruleHostMismatch  = "web:host-mismatch"
	ruleUpstreamCert  = "web:upstream-certificate"
	ruleNoCA          = "web:inspection-unavailable"
	ruleQUIC          = "web:quic"
	ruleIPv6          = "web:ipv6"
	ruleNotRedirected = "web:not-redirected" // inspected device, redirect rule not (yet) installed

	ruleReadOnlyDownload    = "readonly:download"    // file download from a read-only host (ADR-0057)
	ruleReadOnlyUninspected = "readonly:uninspected" // read-only host the Edge cannot inspect
)

// inspector issues interception certificates. It holds, per tenant, the Edge's inspection
// intermediate (whose key never leaves the Edge) and a cache of leaf certificates.
type inspector struct {
	cp    controlPlane
	roots *x509.CertPool // verifies upstream servers; nil = system roots
	// dialOK vets the original destination (upstreamOK; tests allow loopback).
	dialOK func(netip.Addr) bool
	// redirect, when set, replaces the address dialled upstream (tests only).
	redirect func(netip.AddrPort) netip.AddrPort
	// onIssued is called with every new intermediate (the Edge caches it, issue #23).
	onIssued func(tenant string, ca *inspectCA)
	now      func() time.Time
	sf       singleflight.Group

	mu  sync.Mutex
	cas map[string]*inspectCA
}

type inspectCA struct {
	cert     *x509.Certificate
	chain    [][]byte // intermediate, root (DER) — sent after each leaf
	key      *ecdsa.PrivateKey
	leafKey  *ecdsa.PrivateKey // shared by the tenant's leaf certificates
	failedAt time.Time         // last failed refresh, to back off
	leaves   map[string]*tls.Certificate
}

func newInspector(cp controlPlane, roots *x509.CertPool) *inspector {
	return &inspector{cp: cp, roots: roots, dialOK: upstreamOK, now: time.Now, cas: map[string]*inspectCA{}}
}

// usable reports whether ca can sign at now; fresh reports whether it is not yet due for
// renewal (half its lifetime).
// upstreamAddr is the address to dial for original destination dst.
func (in *inspector) upstreamAddr(dst netip.AddrPort) string {
	if in.redirect != nil {
		dst = in.redirect(dst)
	}
	return dst.String()
}

// rootPEM is the tenant's inspection root, the last certificate of the chain, as PEM.
func (ca *inspectCA) rootPEM() string {
	if ca == nil || len(ca.chain) == 0 {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.chain[len(ca.chain)-1]}))
}

func (ca *inspectCA) usable(now time.Time) bool { return ca != nil && now.Before(ca.cert.NotAfter) }

func (ca *inspectCA) fresh(now time.Time) bool {
	if !ca.usable(now) {
		return false
	}
	half := ca.cert.NotBefore.Add(ca.cert.NotAfter.Sub(ca.cert.NotBefore) / 2)
	return now.Before(half)
}

// ca returns the tenant's intermediate, fetching or renewing it from the Control Plane when
// needed. A renewal failure keeps using a still valid intermediate.
func (in *inspector) ca(ctx context.Context, tenant string) (*inspectCA, error) {
	now := in.now()
	in.mu.Lock()
	cur := in.cas[tenant]
	backoff := cur != nil && now.Sub(cur.failedAt) < caRetryAfter
	in.mu.Unlock()
	if cur.fresh(now) || (backoff && cur.usable(now)) {
		return cur, nil
	}
	if backoff {
		return nil, errors.New("inspection intermediate unavailable (backing off)")
	}
	v, err, _ := in.sf.Do(tenant, func() (any, error) { return in.fetch(ctx, tenant) })
	if err != nil {
		in.mu.Lock()
		if c := in.cas[tenant]; c != nil {
			c.failedAt = now
		} else {
			in.cas[tenant] = &inspectCA{failedAt: now, cert: &x509.Certificate{}}
		}
		in.mu.Unlock()
		if cur.usable(now) {
			return cur, nil
		}
		return nil, err
	}
	return v.(*inspectCA), nil
}

func (in *inspector) fetch(ctx context.Context, tenant string) (*inspectCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "inspection " + tenant}}, key)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := in.cp.InspectionCA(ctx, api.InspectionCARequest{TenantID: tenant, CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))})
	if err != nil {
		return nil, err
	}
	certs, err := pki.ParseCertsPEM([]byte(resp.Chain))
	if err != nil {
		return nil, fmt.Errorf("inspection chain: %w", err)
	}
	if len(certs) < 2 {
		return nil, errors.New("inspection chain: intermediate and root expected")
	}
	ic := certs[0]
	// The intermediate must be for our key, a CA limited to leaves, and chain to its root.
	if pub, ok := ic.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(key.Public()) || !ic.IsCA || !ic.MaxPathLenZero {
		return nil, errors.New("inspection intermediate does not match the request")
	}
	if err := ic.CheckSignatureFrom(certs[1]); err != nil {
		return nil, fmt.Errorf("inspection intermediate signature: %w", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	ca := &inspectCA{cert: ic, chain: [][]byte{ic.Raw, certs[1].Raw}, key: key, leafKey: leafKey, leaves: map[string]*tls.Certificate{}}
	in.mu.Lock()
	in.cas[tenant] = ca
	in.mu.Unlock()
	if in.onIssued != nil {
		in.onIssued(tenant, ca)
	}
	return ca, nil
}

// leaf returns a certificate for host signed by ca, from the cache when still valid.
func (in *inspector) leaf(ca *inspectCA, host string) (*tls.Certificate, error) {
	now := in.now()
	in.mu.Lock()
	if c, ok := ca.leaves[host]; ok && now.Before(c.Leaf.NotAfter) {
		in.mu.Unlock()
		return c, nil
	}
	in.mu.Unlock()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     minTime(now.Add(leafValidity), ca.cert.NotAfter),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		tmpl.IPAddresses = []net.IP{ip.AsSlice()}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, ca.leafKey.Public(), ca.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: append([][]byte{der}, ca.chain...), PrivateKey: ca.leafKey, Leaf: leaf}
	in.mu.Lock()
	if len(ca.leaves) >= maxLeafCache {
		clear(ca.leaves)
	}
	ca.leaves[host] = c
	in.mu.Unlock()
	return c, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// serveInspect accepts redirected web connections on ln until ctx is done.
func (e *Edge) serveInspect(ctx context.Context, ln net.Listener) {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	sem := make(chan struct{}, maxInspectFlows)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			e.log.Warn("inspection listener stopped", "err", err)
			return
		}
		tc, ok := c.(*net.TCPConn)
		if !ok {
			_ = c.Close()
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			resetClose(tc)
			continue
		}
		go func() {
			defer func() { <-sem }()
			src := tc.RemoteAddr().(*net.TCPAddr).AddrPort()
			dst, err := e.origDst(tc)
			if err != nil {
				resetClose(tc)
				return
			}
			e.webConn(ctx, tc, netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port()))
		}()
	}
}

// webConn handles one redirected connection from tunnel address src to dst.
func (e *Edge) webConn(ctx context.Context, c net.Conn, src, dst netip.AddrPort) {
	e.webConnFrom(ctx, c, src, dst, originDevice, "")
}

// webConnFrom handles one connection on the web path for the device with tunnel address src.
// Under originIsolation, want is the host the session asked to CONNECT to: the TLS server name
// or Host header must name it, since the host-level checks were made for that name.
func (e *Edge) webConnFrom(ctx context.Context, c net.Conn, src, dst netip.AddrPort, origin flowOrigin, want string) {
	key := packet.FlowKey{Proto: packet.ProtoTCP, Src: src.Addr(), Dst: dst.Addr(), SrcPort: src.Port(), DstPort: dst.Port()}
	e.webConnKeyed(ctx, c, src, dst, origin, want, key, "", nil)
}

// webConnKeyed is webConnFrom for the tracked flow key, whose destination may be the synthetic
// address of the forwarded name steered (ADR-0060; "" for a flow to dst itself). sess is the
// isolation session the connection comes from, nil for a device's own.
func (e *Edge) webConnKeyed(ctx context.Context, c net.Conn, src, dst netip.AddrPort, origin flowOrigin, want string, key packet.FlowKey, steered string, sess *isoSession) {
	d := e.reg.byTunnelIP(src.Addr())
	var cp *policy.Compiled
	var v *ztnaView
	if d != nil {
		cp, v = d.compiled.Load(), d.ztna.Load()
	}
	if cp == nil || v == nil || !e.insp.dialOK(dst.Addr()) {
		resetClose(c)
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(inspectPeekTimeout))
	head, host, proto, err := readHead(c)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		resetClose(c)
		return
	}
	w := &webFlow{e: e, d: d, c: cp, tenant: v.tenant, src: src, dst: dst, host: host, origin: origin, key: key, resolved: steered, sess: sess}
	if steered == "" {
		w.resolved = e.snoop.lookup(d.id, dst.Addr())
	}
	if origin == originIsolation && (host == "" || host != want) {
		w.block(ruleIsolationHostWire, "")
		resetClose(c)
		return
	}
	switch {
	case proto == "tls" && host != "" && cp.Inspects(host):
		w.intercept(ctx, &prefixConn{Conn: c, head: head})
	case proto == "http" && host != "" && (cp.HasWebRules() || cp.Inspects(host)):
		// Inspection alone also has checks on requests: category URLs, SafeSearch, the Host.
		w.scheme = "http"
		w.serveHTTP(ctx, &prefixConn{Conn: c, head: head})
	default:
		// A read-only host must not get past uninspected (ADR-0057); hostDecision normally
		// stopped it already.
		// Both the wire name (SNI or Host) and the name the device resolved count: a bypassed
		// or literal wire name must not carry a read-only host past read-only.
		act, _, ro := e.inspectedHost(cp, host)
		if !ro {
			act, _, ro = e.inspectedHost(cp, w.resolved)
		}
		// Inside an isolation session, read-only and isolate act as allow (ADR-0059).
		if ro && origin != originIsolation {
			dec, block := uninspected(cp, act)
			if block {
				w.block(dec.RuleID, "")
				resetClose(c)
				return
			}
			w.record(policy.ActionAllow, dec.RuleID)
		}
		w.splice(ctx, c, head)
	}
}

// upstreamOK refuses destinations that would make the Edge talk to itself. The packet
// filter has already applied the built-in deny list and policy to dst.
func upstreamOK(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() && !TunnelPrefix4.Contains(a) && !TunnelPrefix6.Contains(a) && !SyntheticPrefix.Contains(a) && !SyntheticPrefix6.Contains(a)
}

// readHead reads until the ClientHello or request head names a host, or proves there is
// none. It returns the bytes read so far.
func readHead(c net.Conn) ([]byte, string, string, error) {
	buf := make([]byte, 0, 2048)
	tmp := make([]byte, 4096)
	for {
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if host, proto, r := peek.Host(buf); r != peek.NeedMore {
			if r != peek.Found {
				return buf, "", proto, nil
			}
			return buf, host, proto, nil
		}
		if err != nil {
			return nil, "", "", err
		}
	}
}

// prefixConn replays head before reading from Conn.
type prefixConn struct {
	net.Conn
	head []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.head) > 0 {
		n := copy(b, p.head)
		p.head = p.head[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// dial opens the upstream connection of w. An isolation session leaves from the Edge: forwarding
// rules do not apply to it yet (ADR-0060).
func (w *webFlow) dial(ctx context.Context) (net.Conn, error) {
	if w.origin == originIsolation {
		return w.e.egressTCPDialer(w.tenant, w.dst.Addr(), inspectDialTimeout).DialContext(ctx, "tcp", w.e.insp.upstreamAddr(w.dst))
	}
	return w.e.dialOut(ctx, outFlow{d: w.d, c: w.c, tenant: w.tenant, key: w.key, src: w.src, dst: w.dst, names: []string{w.host, w.resolved}})
}

// splice forwards c to the destination unchanged, starting with head.
func (w *webFlow) splice(ctx context.Context, c net.Conn, head []byte) {
	defer c.Close()
	up, err := w.dial(ctx)
	if err != nil {
		var fu *forwardUnavailableError
		if errors.As(err, &fu) {
			w.e.exitFailed(w.key, fu.rule)
		}
		resetClose(c)
		return
	}
	defer up.Close()
	if _, err := up.Write(head); err != nil {
		return
	}
	pipe(ctx, c, up, inspectIdle)
}

// pipe copies both ways until both directions end, either side errs, ctx ends or nothing
// moves for idle.
func pipe(ctx context.Context, a, b net.Conn, idle time.Duration) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	act := &activity{}
	act.touch()
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		var n atomic.Uint64
		_, err := io.Copy(countWriter{dst, &n, act}, src)
		if err != nil {
			cancel()
			return
		}
		if hc, ok := dst.(halfCloser); ok {
			_ = hc.CloseWrite()
		}
	}
	wg.Add(2)
	go cp(b, a)
	go cp(a, b)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	t := time.NewTicker(idle / 4)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
		case <-t.C:
			if time.Since(time.Unix(0, act.last.Load())) < idle {
				continue
			}
		}
		_ = a.Close()
		_ = b.Close()
		<-done
		return
	}
}

// webFlow is one inspected connection.
type webFlow struct {
	e      *Edge
	d      *device
	c      *policy.Compiled
	tenant string
	src    netip.AddrPort
	dst    netip.AddrPort
	host   string // SNI (or first Host header for plain HTTP), lowercase
	scheme string
	origin flowOrigin
	// key is the tracked flow, and resolved the name the device resolved for dst (ADR-0060).
	key      packet.FlowKey
	resolved string
	sess     *isoSession // the isolation session behind the connection, or nil
	mcpSeen  sync.Once   // one record per connection for an MCP server that is not in the policy
}

// intercept terminates the client's TLS and proxies its requests.
func (w *webFlow) intercept(ctx context.Context, c net.Conn) {
	ca, err := w.e.insp.ca(ctx, w.tenant)
	if err != nil {
		// Fail closed: a tenant that asked for inspection never gets uninspected traffic.
		w.e.log.Warn("inspection intermediate unavailable; web connection refused", "tenant", w.tenant, "err", err)
		w.block(ruleNoCA, "")
		resetClose(c)
		return
	}
	leaf, err := w.e.insp.leaf(ca, w.host)
	if err != nil {
		w.e.log.Error("inspection leaf", "host", w.host, "err", err)
		resetClose(c)
		return
	}
	tc := tls.Server(c, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"}, // HTTP/2 when the browser offers it (ADR-0023)
		Certificates: []tls.Certificate{*leaf},
	})
	hctx, cancel := context.WithTimeout(ctx, inspectPeekTimeout)
	err = tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		// Typically a client that does not trust the inspection root, or a pinned app.
		w.e.log.Debug("inspection handshake failed", "host", w.host, "device", w.d.id, "err", err)
		_ = c.Close()
		return
	}
	w.scheme = "https"
	w.serveHTTP(ctx, tc)
}

// serveHTTP proxies the HTTP/1.1 requests on c.
func (w *webFlow) serveHTTP(ctx context.Context, c net.Conn) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return w.dial(ctx)
		},
		TLSClientConfig:     &tls.Config{ServerName: w.host, RootCAs: w.e.insp.roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: inspectDialTimeout,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     90 * time.Second,
		// HTTP/2 to the server when it supports it, independent of the browser's protocol.
		// Upgrade requests (WebSocket) still use HTTP/1.1.
		ForceAttemptHTTP2: true,
	}
	defer tr.CloseIdleConnections()
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = w.scheme
			pr.Out.URL.Host = pr.In.Host
			pr.Out.Host = pr.In.Host
			for _, h := range w.c.WebHeaders(w.host) {
				pr.Out.Header.Set(h.Name, h.Value)
			}
			if w.c.SafeSearch() {
				safesearch.Rewrite(w.host, pr.Out.URL, pr.Out.Header)
			}
		},
		Transport:      tr,
		ModifyResponse: w.modifyResponse,
		ErrorLog:       log.New(io.Discard, "", 0),
		ErrorHandler: func(rw http.ResponseWriter, r *http.Request, err error) {
			var ce *tls.CertificateVerificationError
			if errors.As(err, &ce) {
				w.block(ruleUpstreamCert, r.URL.Path)
				blockPage(rw, http.StatusBadGateway, w.host, "the server's certificate is not trusted")
				return
			}
			var fu *forwardUnavailableError
			if errors.As(err, &fu) {
				w.block(fu.Error(), r.URL.Path)
				blockPage(rw, http.StatusBadGateway, w.host, "the network exit your organisation chose for this site is not available")
				return
			}
			if ctx.Err() == nil && r.Context().Err() == nil {
				w.e.log.Debug("inspection upstream", "host", w.host, "err", err)
			}
			rw.WriteHeader(http.StatusBadGateway)
		},
	}
	// HTTP/1.1, and HTTP/2 when the browser negotiated it (ADR-0023). The listener hands out
	// the *tls.Conn itself, which is how net/http recognises an HTTP/2 connection.
	ln := newOneConnListener(c)
	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { w.handle(rw, r, rp) }),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		Protocols:         protos,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: 250},
		ErrorLog:          log.New(io.Discard, "", 0), // handshake and client noise
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				ln.done()
			}
		},
	}
	go func() {
		select {
		case <-ctx.Done():
			_ = srv.Close()
		case <-ln.closed:
		}
	}()
	_ = srv.Serve(ln)
	<-ln.closed
}

// handle decides one request.
func (w *webFlow) handle(rw http.ResponseWriter, r *http.Request, rp *httputil.ReverseProxy) {
	// Every request on the connection must be for the host the connection was opened (and
	// the hostname checks of ADR-0017 were applied) for.
	if reqHost := normHost(r.Host); reqHost != w.host {
		w.block(ruleHostMismatch, r.URL.Path)
		blockPage(rw, http.StatusMisdirectedRequest, reqHost, "this connection is for another host")
		return
	}
	act, rule := w.c.WebDecide(w.host, r.Method, r.URL.Path)
	if w.origin == originIsolation {
		// The session is the isolation: isolate and readonly act as allow; nobody can answer
		// an ask inside it.
		switch act {
		case policy.ActionIsolate, policy.ActionReadOnly:
			act, rule = policy.ActionAllow, ""
		case policy.ActionAsk:
			act = policy.ActionBlock
		}
	}
	if act == policy.ActionBlock {
		w.block("url:"+rule, r.URL.Path)
		blockPage(rw, http.StatusForbidden, w.host, "blocked by your organisation's web policy (rule "+rule+")")
		return
	}
	// Category URL entries (ADR-0022): pages listed under a blocked category.
	if cat, ok := w.e.categoryURL(w.c, w.host, r.URL.Path, r.URL.RawQuery); ok {
		w.block("cat:"+cat+":url", r.URL.Path)
		blockPage(rw, http.StatusForbidden, w.host, "this page is in a category your organisation blocks ("+cat+")")
		return
	}
	// Isolation (ADR-0059): the page runs in a remote browser; nothing goes upstream from here.
	if iso := w.isolate(act, rule); iso != "" && w.origin != originIsolation {
		w.serveIsolated(rw, r, iso)
		return
	}
	// Read-only browsing (ADR-0057): nothing but reads leaves the device. Any body counts,
	// whatever the method, and so does an upgrade (WebSocket carries data once open).
	if ro := w.readOnly(act, rule); ro != "" && w.origin != originIsolation && (!readOnlyMethod(r.Method) || r.Header.Get("Upgrade") != "" || r.ContentLength != 0) {
		w.block(ro, r.URL.Path)
		readOnlyPage(rw, w.host, ro)
		return
	}
	// Tools of MCP servers (ADR-0069). After every check above: a rule can only restrict.
	if !w.checkMCP(rw, r) {
		return
	}
	checks, av := w.c.DLPChecks(w.host), w.c.Malware().Uploads
	if (len(checks) > 0 || av) && r.Body != nil && r.Body != http.NoBody {
		if rule, ok := w.scanBody(r, checks, av); !ok {
			msg := "the upload contains data your organisation's policy does not allow (rule " + rule + ")"
			if strings.HasPrefix(rule, "malware:") {
				msg = "the upload was blocked by the malware scan (" + rule + ")"
			}
			blockPage(rw, http.StatusForbidden, w.host, msg)
			return
		}
	}
	rp.ServeHTTP(rw, r)
}

// scanMalware scans b (the whole content when complete). It returns false and the rule when
// the content must be blocked: malware found, or unscanned under BlockUnscanned.
func (w *webFlow) scanMalware(ctx context.Context, b []byte, complete bool) (string, bool) {
	block := w.c.Malware().BlockUnscanned
	if !complete {
		if block {
			w.record(policy.ActionBlock, "malware:unscanned")
			return "malware:unscanned", false
		}
		return "", true
	}
	sig, err := w.e.av.scan(ctx, b)
	switch {
	case err != nil:
		w.e.log.Warn("malware scan failed; content unscanned", "host", w.host, "err", err)
		if block {
			w.record(policy.ActionBlock, "malware:unscanned")
			return "malware:unscanned", false
		}
		return "", true
	case sig != "":
		rule := "malware:" + sig
		w.record(policy.ActionBlock, rule)
		return rule, false
	}
	return "", true
}

// multipartParts returns the bodies of the parts of a multipart body, or nil. ok reports
// that the whole body parsed; otherwise the parts read so far are returned.
func multipartParts(contentType string, body []byte) (parts [][]byte, ok bool) {
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.HasPrefix(mt, "multipart/") || params["boundary"] == "" {
		return nil, false
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	var out [][]byte
	for len(out) < 256 {
		p, err := mr.NextRawPart()
		if errors.Is(err, io.EOF) {
			return out, true
		}
		if err != nil {
			break
		}
		b, err := io.ReadAll(p)
		if err != nil {
			break
		}
		out = append(out, b)
	}
	return out, false
}

// fileDownload reports whether a response is a file download to scan: an attachment, or a
// type that is not page content or media streamed to the browser (ADR-0020).
func fileDownload(resp *http.Response) bool {
	if resp.Request != nil && resp.Request.Method == http.MethodHead {
		return false
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return false
	}
	if strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Disposition")), "attachment") {
		return true
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
	for _, skip := range []string{"text/", "image/", "video/", "audio/", "font/", "multipart/",
		"application/json", "application/javascript", "application/x-javascript", "application/xml",
		"application/grpc", "application/x-ndjson", "application/manifest+json"} {
		if strings.HasPrefix(ct, skip) {
			return false
		}
	}
	return true
}

// scanDownload scans a file download and replaces the response with a block page when it
// must not reach the device.
func (w *webFlow) scanDownload(resp *http.Response) error {
	if ro := w.readOnlyFor(resp.Request); ro != "" && readOnlyDownload(resp) {
		w.block(ruleReadOnlyDownload, resp.Request.URL.Path)
		_ = resp.Body.Close()
		var page bytes.Buffer
		rec := &bufferWriter{h: http.Header{}, b: &page}
		readOnlyPage(rec, w.host, ro)
		replaceResponse(resp, rec.h, &page)
		return nil
	}
	av, dl := w.c.Malware().Downloads, w.downloadChecks()
	if (!av && len(dl) == 0) || !fileDownload(resp) {
		return nil
	}
	rule, ok := "", true
	if resp.StatusCode == http.StatusPartialContent {
		// A range is not the whole file: it cannot be judged on its own.
		if av {
			rule, ok = w.scanMalware(resp.Request.Context(), nil, false)
		}
		if ok {
			rule, ok = w.runDLP(resp.Request.Context(), dl, resp.Header, nil, false)
		}
	} else {
		limit := 0
		if av {
			limit = maxAVScan
		}
		if len(dl) > 0 {
			limit = max(limit, maxDLPScan)
		}
		head, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
		if err != nil {
			return err
		}
		complete := len(head) <= limit
		if complete {
			_ = resp.Body.Close()
			resp.Body = io.NopCloser(bytes.NewReader(head))
		} else {
			resp.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}
		}
		if av {
			rule, ok = w.scanMalware(resp.Request.Context(), head, len(head) <= maxAVScan)
		}
		if ok {
			rule, ok = w.runDLP(resp.Request.Context(), dl, resp.Header, head, len(head) <= maxDLPScan)
		}
	}
	if !ok {
		w.replaceDownload(resp, rule)
	}
	return nil
}

// downloadChecks returns the DLP checks that apply to downloads from the host.
func (w *webFlow) downloadChecks() (dl []policy.DLPCheck) {
	for _, ch := range w.c.DLPChecks(w.host) {
		if ch.Downloads {
			dl = append(dl, ch)
		}
	}
	return dl
}

// replaceDownload puts a block page in place of a download that rule refused.
func (w *webFlow) replaceDownload(resp *http.Response, rule string) {
	_ = resp.Body.Close()
	var page bytes.Buffer
	rec := &bufferWriter{h: http.Header{}, b: &page}
	why := "the download was blocked by the malware scan (" + rule + ")"
	if strings.HasPrefix(rule, "dlp:") {
		why = "the download contains data your organisation's policy does not allow (rule " + rule + ")"
	}
	blockPage(rec, http.StatusForbidden, w.host, why)
	replaceResponse(resp, rec.h, &page)
}

// replaceResponse turns resp into a 403 with header h and body page.
func replaceResponse(resp *http.Response, h http.Header, page *bytes.Buffer) {
	resp.StatusCode, resp.Status = http.StatusForbidden, "403 Forbidden"
	resp.Header = h
	resp.ContentLength = int64(page.Len())
	resp.Header.Set("Content-Length", fmt.Sprint(page.Len()))
	resp.Body = io.NopCloser(page)
	resp.TransferEncoding = nil
}

// readOnly returns the read-only rule for a request that the URL rules decided with act and
// rule (ADR-0057): a readonly rule; no rule: the host's read-only category; "" otherwise. URL
// rules win over categories.
func (w *webFlow) readOnly(act policy.Action, rule string) string {
	switch {
	case act == policy.ActionReadOnly:
		return "readonly:url:" + rule
	case rule != "":
		return ""
	}
	cat, _ := w.e.categoryOutcome(w.c, w.host, w.c.ReadOnlyCategories(), "readonly")
	return cat
}

// readOnlyFor is readOnly for request r.
func (w *webFlow) readOnlyFor(r *http.Request) string {
	if r == nil {
		return ""
	}
	return w.readOnly(w.c.WebDecide(w.host, r.Method, r.URL.Path))
}

// readOnlyDownload reports whether resp, on a read-only host (ADR-0057), is a file reaching the
// device: an attachment, or a file opened as a page (Sec-Fetch-Dest document, frame, embed or
// object; no header: not a browser, judged the same way). Sub-resources (scripts, media,
// fonts, workers) and data the page fetches (JSON and XML variants, WebAssembly, streaming
// manifests) pass; other fetched content, such as application/octet-stream, does not.
func readOnlyDownload(resp *http.Response) bool {
	if !fileDownload(resp) {
		return false
	}
	if strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Disposition")), "attachment") {
		return true
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
	dest := ""
	if resp.Request != nil {
		dest = strings.ToLower(resp.Request.Header.Get("Sec-Fetch-Dest"))
	}
	switch dest {
	case "document", "iframe", "frame", "embed", "object":
		return true
	case "", "empty": // not a browser; fetch or XHR
		return !webData(ct)
	default: // script, style, image, font, audio, video, track, manifest, worker, ...
		return false
	}
}

// webData reports whether ct is data a page loads for itself rather than a file for the user.
func webData(ct string) bool {
	switch ct {
	case "application/wasm", "application/vnd.apple.mpegurl", "application/x-mpegurl",
		"application/x-protobuf", "application/protobuf", "application/grpc-web", "application/grpc-web+proto":
		return true
	}
	return strings.HasSuffix(ct, "+json") || strings.HasSuffix(ct, "+xml")
}

// readOnlyMethod reports whether method only reads (ADR-0057). Methods are case-sensitive.
func readOnlyMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

// readOnlyPage answers a request refused by read-only browsing.
func readOnlyPage(rw http.ResponseWriter, host, rule string) {
	blockPage(rw, http.StatusForbidden, host, "this site is open in read-only mode: you can read it, but not send data or download files (rule "+
		rule+"). Ask your administrator if you need more")
}

// bufferWriter is a minimal http.ResponseWriter into a buffer.
type bufferWriter struct {
	h http.Header
	b *bytes.Buffer
}

func (bw *bufferWriter) Header() http.Header         { return bw.h }
func (bw *bufferWriter) Write(p []byte) (int, error) { return bw.b.Write(p) }
func (bw *bufferWriter) WriteHeader(int)             {}

// maxDLPScan is how much of a request body DLP scans (ADR-0019). Larger bodies are
// "unscanned": they pass, unless a rule has BlockUnscanned.
const maxDLPScan = 8 << 20

// scanBody runs the DLP checks on the request body. It returns false and the rule when the
// request must be blocked. The body is replaced so that the scanned bytes are still sent.
// Matches are recorded, but never what matched.
func (w *webFlow) scanBody(r *http.Request, checks []policy.DLPCheck, av bool) (string, bool) {
	limit := 0
	if len(checks) > 0 {
		limit = maxDLPScan
	}
	if av {
		limit = max(limit, maxAVScan)
	}
	head, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if err != nil {
		return "dlp:read-error", false
	}
	if len(head) <= limit {
		r.Body = io.NopCloser(bytes.NewReader(head))
	} else {
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(head), r.Body), r.Body}
	}
	if av {
		// File signatures are anchored at the start of a file, so each part of a multipart
		// upload is scanned on its own (found by SEC-DP-124), and so is the whole body.
		parts, _ := multipartParts(r.Header.Get("Content-Type"), head)
		for _, blob := range append(parts, head) {
			if rule, ok := w.scanMalware(r.Context(), blob, len(head) <= maxAVScan); !ok {
				return rule, false
			}
		}
	}
	return w.runDLP(r.Context(), checks, r.Header, head, len(head) <= maxDLPScan)
}

// runDLP evaluates DLP checks on content with headers h (Content-Encoding, Content-Type).
// complete is false when only a prefix was read. Containers (ZIP, Office documents, PDF,
// gzip) are scanned by their extracted text (ADR-0021). It returns false and the rule when
// the content must be blocked.
func (w *webFlow) runDLP(ctx context.Context, checks []policy.DLPCheck, h http.Header, body []byte, complete bool) (string, bool) {
	if len(checks) == 0 {
		return "", true
	}
	var blobs [][]byte
	scanned := complete
	if complete {
		dec, ok := dlp.Decode(h.Get("Content-Encoding"), body)
		if !ok {
			scanned = false
		} else {
			if strings.HasPrefix(strings.ToLower(h.Get("Content-Type")), "application/x-www-form-urlencoded") {
				// Form values carry "+" for spaces and percent-escapes; scan the decoded form.
				if u, err := url.QueryUnescape(string(dec)); err == nil {
					dec = []byte(u)
				}
			}
			// A multipart body that parses is scanned part by part, so that nothing counts
			// twice; one that does not parse is scanned whole as well.
			parts, ok := multipartParts(h.Get("Content-Type"), dec)
			if !ok {
				parts = append(parts, dec)
			}
			for _, p := range parts {
				ex := dlp.ExtractWith(p, dlp.Options{OCR: w.e.ocrFunc(ctx)})
				blobs = append(blobs, ex.Blobs...)
				scanned = scanned && ex.Complete
			}
		}
	}
	for _, ch := range checks {
		n := 0
		missing := false
		for _, b := range blobs {
			if ch.Matcher != nil {
				for _, c := range ch.Matcher.Counts(b) {
					n += c
				}
			}
			for _, name := range ch.Datasets {
				d := w.e.datasets.get(w.tenant, name)
				if d == nil {
					missing = true // not loaded: this rule cannot be fully evaluated
					continue
				}
				n += d.Count(b)
			}
		}
		rule := "dlp:" + ch.ID
		hit := n >= ch.MinMatches
		if !hit && (!scanned || missing) && ch.BlockUnscanned {
			hit, rule = true, rule+":unscanned"
		}
		if !hit {
			continue
		}
		w.record(ch.Action, rule)
		if ch.Action == policy.ActionBlock {
			return rule, false
		}
	}
	return "", true
}

// normHost lowercases host and strips a port and a trailing dot.
func normHost(h string) string {
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
}

// block records a request (or connection) refused on the inspection path.
func (w *webFlow) block(rule, _ string) { w.record(policy.ActionBlock, rule) }

// record adds a flow record for a decision on the inspection path.
func (w *webFlow) record(act policy.Action, rule string) {
	w.e.flows.add(w.flowRecord(time.Now(), act, rule))
}

func (w *webFlow) flowRecord(now time.Time, act policy.Action, rule string) api.FlowRecord {
	where := "edge"
	if w.origin == originIsolation {
		where = "isolation"
	}
	return api.FlowRecord{
		Start: now, End: now, Where: where, DeviceID: w.d.id,
		Flow:     policy.Flow{Protocol: "tcp", SrcIP: w.src.Addr().String(), DstIP: w.dst.Addr().String(), DstPort: w.dst.Port(), Domain: w.host},
		Decision: policy.Decision{Action: act, RuleID: rule, Layer: LayerWeb, Log: true},
	}
}

func blockPage(rw http.ResponseWriter, code int, host, why string) {
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(code)
	_, _ = fmt.Fprintf(rw, "<!doctype html><title>Blocked</title><h1>Access blocked</h1><p>%s: %s.</p>\n",
		html.EscapeString(host), html.EscapeString(why))
}

// oneConnListener hands out one connection, then blocks until the server reports it closed.
type oneConnListener struct {
	once   sync.Once
	conn   chan net.Conn
	closed chan struct{}
	addr   net.Addr
}

func newOneConnListener(c net.Conn) *oneConnListener {
	l := &oneConnListener{conn: make(chan net.Conn, 1), closed: make(chan struct{}), addr: c.LocalAddr()}
	l.conn <- c
	return l
}

func (l *oneConnListener) done() { l.once.Do(func() { close(l.closed) }) }

func (l *oneConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conn:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.addr }

// webBlockRule is the rule that blocks a new flow which would escape the inspection path, or
// "": QUIC (UDP 443) of a device with TLS inspection on; and, when redirected is false (no
// installed redirect covers the flow's source yet, or IPv6 inspection is off: issue #92),
// HTTPS of a device with TLS inspection on and plain HTTP of a device with web rules. Refusing
// at the first packet fails closed and lets browsers fall back (to TCP, and to IPv4).
func webBlockRule(c *policy.Compiled, proto uint8, dst netip.Addr, port uint16, redirected bool) string {
	switch {
	case proto == packet.ProtoUDP && port == 443 && c.InspectEnabled():
		return ruleQUIC
	case redirected || proto != packet.ProtoTCP:
		return ""
	case port == 443 && c.InspectEnabled(), port == 80 && (c.InspectEnabled() || c.HasWebRules()):
		if dst.Is6() {
			return ruleIPv6
		}
		return ruleNotRedirected
	}
	return ""
}
