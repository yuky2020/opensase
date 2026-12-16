// Package wgtls carries WireGuard packets over a TLS stream (ADR-0056): the fallback
// transport for networks that allow only TCP 443. Each packet is one frame, a 2-byte
// big-endian length followed by the packet. The TLS connection itself (pqsession.Harden,
// ALPN api.WGOverTLSALPN, mTLS) is set up by the caller; WireGuard still encrypts and
// authenticates every packet, with the post-quantum PSK of ADR-0002.
package wgtls

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// MaxFrame is the largest payload a frame can carry (the 2-byte length). It is also
// wireguard-go's largest message, so every packet the device produces fits.
const MaxFrame = 65535

// writeTimeout bounds one Send, so a stalled peer cannot block WireGuard's send path.
const writeTimeout = 10 * time.Second

// ErrFrameSize is returned for an empty frame or a payload larger than MaxFrame.
var ErrFrameSize = errors.New("wgtls: invalid frame size")

// WriteFrames writes bufs as consecutive frames with a single Write, so frames written by
// concurrent callers that serialize on w never interleave. Nothing is written if any payload
// is empty or larger than MaxFrame.
func WriteFrames(w io.Writer, bufs [][]byte) error {
	total := 0
	for _, p := range bufs {
		if len(p) == 0 || len(p) > MaxFrame {
			return fmt.Errorf("%w: %d bytes", ErrFrameSize, len(p))
		}
		total += 2 + len(p)
	}
	out := make([]byte, 0, total)
	for _, p := range bufs {
		out = binary.BigEndian.AppendUint16(out, uint16(len(p)))
		out = append(out, p...)
	}
	n, err := w.Write(out)
	if err == nil && n != len(out) {
		err = io.ErrShortWrite
	}
	return err
}

// ReadFrame reads one frame into buf and returns the payload length. It returns io.EOF only
// at a frame boundary, io.ErrUnexpectedEOF for a truncated frame, ErrFrameSize for a
// zero-length frame and io.ErrShortBuffer if buf is too small. After any error the stream
// is out of sync and must be closed.
func ReadFrame(r io.Reader, buf []byte) (int, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 {
		return 0, fmt.Errorf("%w: 0 bytes", ErrFrameSize)
	}
	if n > len(buf) {
		return 0, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, io.ErrUnexpectedEOF
		}
		return 0, err
	}
	return n, nil
}

// Endpoint is a WireGuard endpoint (conn.Endpoint) backed by one stream connection.
// Sends are serialized; Close is idempotent and closes the connection.
type Endpoint struct {
	c      net.Conn
	remote netip.AddrPort
	local  netip.AddrPort
	mu     sync.Mutex // serializes writes
	once   sync.Once
	done   chan struct{}
}

// NewEndpoint wraps c, which the caller has already authenticated.
func NewEndpoint(c net.Conn) *Endpoint {
	return &Endpoint{c: c, remote: addrPort(c.RemoteAddr()), local: addrPort(c.LocalAddr()), done: make(chan struct{})}
}

func addrPort(a net.Addr) netip.AddrPort {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.AddrPort()
	}
	return netip.AddrPort{}
}

// Conn returns the underlying connection, for the reader.
func (e *Endpoint) Conn() net.Conn { return e.c }

// Send writes bufs as frames. It fails once the endpoint is closed.
func (e *Endpoint) Send(bufs [][]byte) error {
	select {
	case <-e.done:
		return net.ErrClosed
	default:
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.c.SetWriteDeadline(time.Now().Add(writeTimeout))
	if err := WriteFrames(e.c, bufs); err != nil {
		if !errors.Is(err, ErrFrameSize) {
			_ = e.Close() // a failed or partial write leaves the stream out of sync
		}
		return err
	}
	return nil
}

// Close closes the connection; Done is closed afterwards.
func (e *Endpoint) Close() error {
	var err error
	e.once.Do(func() {
		close(e.done)
		err = e.c.Close()
	})
	return err
}

// Done is closed when the endpoint is closed.
func (e *Endpoint) Done() <-chan struct{} { return e.done }

// conn.Endpoint methods.

// ClearSrc does nothing: the source is fixed by the connection.
func (e *Endpoint) ClearSrc() {}

// SrcToString returns the local address of the connection.
func (e *Endpoint) SrcToString() string { return e.local.String() }

// DstToString returns "tcp/" and the remote address. The prefix keeps it from being read
// as a UDP endpoint, for example by the Edge's mesh endpoint report (ADR-0034).
func (e *Endpoint) DstToString() string { return "tcp/" + e.remote.String() }

// DstToBytes returns the remote address, used by WireGuard for cookie (mac2) calculations.
func (e *Endpoint) DstToBytes() []byte {
	b, _ := e.remote.MarshalBinary()
	return b
}

// DstIP returns the remote IP address.
func (e *Endpoint) DstIP() netip.Addr { return e.remote.Addr() }

// SrcIP returns the local IP address.
func (e *Endpoint) SrcIP() netip.Addr { return e.local.Addr() }
