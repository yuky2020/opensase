package connector

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yuky2020/opensase/internal/udpframe"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

const (
	udpStreamIdle    = 60 * time.Second
	udpDNSStreamIdle = 30 * time.Second
)

// MatchAppUDP returns the first app whose Domains match name and whose UDPPorts contain port.
// Empty UDPPorts means no UDP access.
func MatchAppUDP(apps []policy.PrivateApp, name string, port uint16) (policy.PrivateApp, bool) {
	name = normalize(name)
	if name == "" || port == 0 {
		return policy.PrivateApp{}, false
	}
	for _, a := range apps {
		if domainMatch(a.Domains, name) && portMatch(a.UDPPorts, port) {
			return a, true
		}
	}
	return policy.PrivateApp{}, false
}

func (h *DialHandler) udpIdle(port uint16) time.Duration {
	if h.Idle > 0 {
		return h.Idle
	}
	if port == 53 {
		return udpDNSStreamIdle
	}
	return udpStreamIdle
}

// serveUDP handles POST /v1/dial-udp (ADR-0049): one HTTP/2 stream carries length-prefixed
// datagrams for a single client UDP 4-tuple to a connected UDP socket toward the app target.
func (h *DialHandler) serveUDP(w http.ResponseWriter, r *http.Request) {
	target := r.Header.Get(api.BrokerHeaderTarget)
	device := r.Header.Get(api.BrokerHeaderDevice)
	appHdr := r.Header.Get(api.BrokerHeaderApp)
	lg := h.log().With("edge", h.EdgeID, "target", target, "app", appHdr, "device", device, "proto", "udp")
	host, portStr, err := net.SplitHostPort(target)
	port, perr := strconv.ParseUint(portStr, 10, 16)
	if err != nil || perr != nil || port == 0 || host == "" {
		lg.Info("udp dial refused: bad target")
		http.Error(w, "bad target", http.StatusBadRequest)
		return
	}
	var apps []policy.PrivateApp
	if h.Apps != nil {
		apps = h.Apps()
	}
	app, ok := MatchAppUDP(apps, host, uint16(port))
	if !ok {
		lg.Info("udp dial refused: target not in connector apps")
		http.Error(w, "target not allowed", http.StatusForbidden)
		return
	}
	lg = lg.With("app", app.ID)
	res := h.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	ctx, cancel := context.WithTimeout(r.Context(), dialTimeout)
	defer cancel()
	addrs, err := res.LookupNetIP(ctx, "ip", normalize(host))
	if err != nil {
		lg.Info("udp dial failed: resolve", "err", err)
		http.Error(w, "resolve failed", http.StatusBadGateway)
		return
	}
	var ok2 []netip.Addr
	for _, a := range addrs {
		if h.allowedAddr(a) {
			ok2 = append(ok2, a.Unmap())
		}
	}
	if len(ok2) == 0 {
		lg.Warn("udp dial refused: name resolves only to forbidden addresses", "addrs", addrs)
		http.Error(w, "address not allowed", http.StatusForbidden)
		return
	}
	d := h.Dialer
	if d == nil {
		d = &net.Dialer{Timeout: dialTimeout}
	}
	var backend net.Conn
	for _, a := range ok2 {
		backend, err = d.DialContext(ctx, "udp", netip.AddrPortFrom(a, uint16(port)).String())
		if err == nil {
			break
		}
	}
	if backend == nil {
		lg.Info("udp dial failed", "err", err)
		http.Error(w, "dial failed", http.StatusBadGateway)
		return
	}
	defer backend.Close()
	rc := http.NewResponseController(w)
	_ = rc.EnableFullDuplex() // HTTP/1 only; HTTP/2 is already full duplex
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		lg.Info("udp dial aborted: flush", "err", err)
		return
	}
	start := time.Now()
	lg.Info("udp flow opened", "remote", backend.RemoteAddr().String())
	out, in := relayUDP(r.Context(), backend, r.Body, flushWriter{w, rc}, h.udpIdle(uint16(port)))
	lg.Info("udp flow closed", "bytesToApp", out, "bytesFromApp", in, "duration", time.Since(start).Round(time.Millisecond).String())
}

// relayUDP relays framed datagrams between the HTTP/2 stream (body/resp) and a connected UDP
// socket until either side errors, ctx is done, or idle passes without a datagram in either
// direction. Returns payload byte counts (excluding framing headers).
func relayUDP(ctx context.Context, backend net.Conn, body io.ReadCloser, resp io.Writer, idle time.Duration) (out, in uint64) {
	ctx, cancel := context.WithCancel(ctx)
	var closeOnce sync.Once
	closeAll := func() {
		closeOnce.Do(func() {
			cancel()
			_ = backend.Close()
			_ = body.Close()
		})
	}
	stop := context.AfterFunc(ctx, closeAll)
	defer stop()
	defer closeAll()

	var nOut, nIn atomic.Uint64
	var last atomic.Int64
	last.Store(time.Now().UnixNano())

	var wg sync.WaitGroup
	wg.Add(2)

	// Edge -> app
	go func() {
		defer wg.Done()
		defer closeAll()
		buf := make([]byte, api.BrokerMaxDatagram)
		for {
			n, err := udpframe.ReadDatagram(body, buf)
			if err != nil {
				return
			}
			if _, err := backend.Write(buf[:n]); err != nil {
				return
			}
			nOut.Add(uint64(n))
			last.Store(time.Now().UnixNano())
		}
	}()

	// app -> Edge
	go func() {
		defer wg.Done()
		defer closeAll()
		buf := make([]byte, api.BrokerMaxDatagram+1)
		for {
			rem := idle - time.Since(time.Unix(0, last.Load()))
			if rem <= 0 {
				return
			}
			_ = backend.SetReadDeadline(time.Now().Add(rem))
			n, err := backend.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil {
					if time.Since(time.Unix(0, last.Load())) < idle {
						continue
					}
				}
				return
			}
			if n > api.BrokerMaxDatagram {
				continue
			}
			if err := udpframe.WriteDatagram(resp, buf[:n]); err != nil {
				return
			}
			nIn.Add(uint64(n))
			last.Store(time.Now().UnixNano())
		}
	}()

	wg.Wait()
	return nOut.Load(), nIn.Load()
}
