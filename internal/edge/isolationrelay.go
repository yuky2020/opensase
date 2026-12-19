package edge

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/yuky2020/opensase/internal/udpframe"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/metrics"
)

// Media relay for isolation sessions (ADR-0059). The remote browser's video reaches the device
// only through the Edge: each session gets one UDP port on the Edge tunnel address, announced
// to the viewer as the node's only ICE candidate. Datagrams from the session's device go to the
// node over its HTTP/2 media stream (udpframe); datagrams from the node go back to the device's
// last source port. Anything from another address is dropped.

// defaultIsolationPorts is the UDP port range of the relay (1000 concurrent sessions).
const defaultIsolationPorts = "40000-40999"

var errRelayFull = errors.New("isolation relay: no free port")

// parsePortRange parses "lo-hi" with 1 <= lo <= hi <= 65535.
func parsePortRange(s string) (lo, hi uint16, err error) {
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, fmt.Errorf("port range %q: want lo-hi", s)
	}
	l, err1 := strconv.ParseUint(strings.TrimSpace(a), 10, 16)
	h, err2 := strconv.ParseUint(strings.TrimSpace(b), 10, 16)
	if err1 != nil || err2 != nil || l == 0 || h < l {
		return 0, 0, fmt.Errorf("port range %q: want 1 <= lo <= hi <= 65535", s)
	}
	return uint16(l), uint16(h), nil
}

type relaySession struct {
	id     string
	device netip.Addr
	port   uint16
	pc     *net.UDPConn

	mu     sync.Mutex
	last   netip.AddrPort     // the device's last source address
	stream io.ReadWriteCloser // the node's media stream, once attached
	wmu    sync.Mutex         // serialises writes to stream
	done   chan struct{}      // closed when the session closes
	once   sync.Once
}

type mediaRelay struct {
	addr    netip.Addr
	lo, hi  uint16
	dropped atomic.Uint64
	metric  *metrics.Counter // optional mirror of dropped

	mu     sync.Mutex
	byID   map[string]*relaySession
	byPort map[uint16]*relaySession
}

func newMediaRelay(addr netip.Addr, lo, hi uint16) *mediaRelay {
	return &mediaRelay{addr: addr, lo: lo, hi: hi, byID: map[string]*relaySession{}, byPort: map[uint16]*relaySession{}}
}

func (r *mediaRelay) drop() {
	r.dropped.Add(1)
	if r.metric != nil {
		r.metric.Inc()
	}
}

// open binds the lowest free port of the range for session id and the device's tunnel address.
func (r *mediaRelay) open(id string, device netip.Addr) (uint16, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.byID[id]; dup {
		return 0, fmt.Errorf("isolation relay: session %q already open", id)
	}
	for p := uint32(r.lo); p <= uint32(r.hi); p++ {
		port := uint16(p)
		if _, used := r.byPort[port]; used {
			continue
		}
		pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(r.addr, port)))
		if err != nil {
			continue // taken by something else: try the next one
		}
		s := &relaySession{id: id, device: device.Unmap(), port: port, pc: pc, done: make(chan struct{})}
		r.byID[id] = s
		r.byPort[port] = s
		go r.fromDevice(s)
		return port, nil
	}
	return 0, errRelayFull
}

// fromDevice forwards the device's datagrams to the node stream.
func (r *mediaRelay) fromDevice(s *relaySession) {
	buf := make([]byte, api.BrokerMaxDatagram)
	for {
		n, src, err := s.pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			return // closed
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		if src.Addr() != s.device {
			r.drop()
			continue
		}
		s.mu.Lock()
		s.last = src
		st := s.stream
		s.mu.Unlock()
		if st == nil {
			continue // node not attached yet
		}
		s.wmu.Lock()
		err = udpframe.WriteDatagram(st, buf[:n])
		s.wmu.Unlock()
		if err != nil {
			_ = st.Close()
		}
	}
}

// permits reports whether src may send to port: only the device of the session on that port.
func (r *mediaRelay) permits(port uint16, src netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.byPort[port]
	return ok && s.device == src.Unmap()
}

// attach connects the node's media stream to session id. The returned channel closes when the
// session closes or the stream ends.
func (r *mediaRelay) attach(id string, stream io.ReadWriteCloser) (<-chan struct{}, error) {
	r.mu.Lock()
	s, ok := r.byID[id]
	r.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("isolation relay: no session %q", id)
	}
	s.mu.Lock()
	if s.stream != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("isolation relay: session %q already attached", id)
	}
	s.stream = stream
	s.mu.Unlock()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		buf := make([]byte, api.BrokerMaxDatagram)
		for {
			n, err := udpframe.ReadDatagram(stream, buf)
			if err != nil {
				return
			}
			s.mu.Lock()
			to := s.last
			s.mu.Unlock()
			if !to.IsValid() {
				continue // the device has not sent anything yet: no port to answer to
			}
			_, _ = s.pc.WriteToUDPAddrPort(buf[:n], to)
		}
	}()
	out := make(chan struct{})
	go func() {
		select {
		case <-ended:
		case <-s.done:
			_ = stream.Close()
			<-ended
		}
		close(out)
	}()
	return out, nil
}

// close ends session id: frees its port and closes the node stream. Unknown IDs are a no-op.
func (r *mediaRelay) close(id string) {
	r.mu.Lock()
	s, ok := r.byID[id]
	if ok {
		delete(r.byID, id)
		delete(r.byPort, s.port)
	}
	r.mu.Unlock()
	if !ok {
		return
	}
	s.once.Do(func() {
		_ = s.pc.Close()
		close(s.done)
	})
}

func (r *mediaRelay) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byID)
}

// sessionPort returns the relay port of session id, or 0.
func (r *mediaRelay) sessionPort(id string) uint16 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.byID[id]; ok {
		return s.port
	}
	return 0
}
