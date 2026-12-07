// Package udpframe encodes and decodes length-prefixed UDP datagrams carried over the
// Edge-to-Connector HTTP/2 POST /v1/dial-udp stream (ADR-0049).
package udpframe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/yuky2020/opensase/pkg/api"
)

// ErrDatagramTooLarge is returned when a datagram payload exceeds api.BrokerMaxDatagram.
var ErrDatagramTooLarge = errors.New("udpframe: datagram exceeds maximum length")

// WriteDatagram writes one framed datagram (2-byte big-endian length followed by payload) to w
// in a single Write call. Zero-length payloads are allowed; payloads larger than
// api.BrokerMaxDatagram are rejected with ErrDatagramTooLarge.
func WriteDatagram(w io.Writer, p []byte) error {
	if len(p) > api.BrokerMaxDatagram {
		return fmt.Errorf("%w: %d > %d", ErrDatagramTooLarge, len(p), api.BrokerMaxDatagram)
	}
	frame := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(p)))
	copy(frame[2:], p)
	n, err := w.Write(frame)
	if err != nil {
		return err
	}
	if n != len(frame) {
		return io.ErrShortWrite
	}
	return nil
}

// ReadDatagram reads one framed datagram from r into buf, which should have at least
// api.BrokerMaxDatagram bytes of length. Clean EOF before the length header returns io.EOF;
// a truncated header or body returns io.ErrUnexpectedEOF. A frame length above
// api.BrokerMaxDatagram returns ErrDatagramTooLarge and leaves the stream unusable.
func ReadDatagram(r io.Reader, buf []byte) (int, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n > api.BrokerMaxDatagram {
		return 0, fmt.Errorf("%w: %d > %d", ErrDatagramTooLarge, n, api.BrokerMaxDatagram)
	}
	if n > len(buf) {
		return 0, io.ErrShortBuffer
	}
	if n == 0 {
		return 0, nil
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, io.ErrUnexpectedEOF
		}
		return 0, err
	}
	return n, nil
}
