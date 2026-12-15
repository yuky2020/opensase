package wgtls

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		size int
	}{
		{"one byte", 1},
		{"handshake initiation", 148},
		{"typical data", 1420},
		{"max", MaxFrame},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := make([]byte, tt.size)
			for i := range p {
				p[i] = byte(i * 7)
			}
			var b bytes.Buffer
			if err := WriteFrames(&b, [][]byte{p, p[:1]}); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, MaxFrame)
			n, err := ReadFrame(&b, buf)
			if err != nil || !bytes.Equal(buf[:n], p) {
				t.Fatalf("first frame: n=%d err=%v", n, err)
			}
			n, err = ReadFrame(&b, buf)
			if err != nil || n != 1 || buf[0] != p[0] {
				t.Fatalf("second frame: n=%d err=%v", n, err)
			}
			if _, err := ReadFrame(&b, buf); !errors.Is(err, io.EOF) {
				t.Fatalf("at boundary: err=%v, want io.EOF", err)
			}
		})
	}
}

func TestWriteFramesRejects(t *testing.T) {
	tests := []struct {
		name string
		bufs [][]byte
	}{
		{"empty payload", [][]byte{{}}},
		{"oversize", [][]byte{make([]byte, MaxFrame+1)}},
		{"oversize after valid", [][]byte{{1}, make([]byte, MaxFrame+1)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b bytes.Buffer
			if err := WriteFrames(&b, tt.bufs); !errors.Is(err, ErrFrameSize) {
				t.Fatalf("err=%v, want ErrFrameSize", err)
			}
			if b.Len() != 0 {
				t.Fatalf("wrote %d bytes on error", b.Len())
			}
		})
	}
}

func TestReadFrameErrors(t *testing.T) {
	zero := []byte{0, 0}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], 10)
	tests := []struct {
		name string
		in   []byte
		buf  int
		want error
	}{
		{"zero length", zero, MaxFrame, ErrFrameSize},
		{"truncated header", []byte{0}, MaxFrame, io.ErrUnexpectedEOF},
		{"truncated body", append(hdr[:], 1, 2, 3), MaxFrame, io.ErrUnexpectedEOF},
		{"short buffer", append(hdr[:], make([]byte, 10)...), 5, io.ErrShortBuffer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ReadFrame(bytes.NewReader(tt.in), make([]byte, tt.buf))
			if !errors.Is(err, tt.want) {
				t.Fatalf("err=%v, want %v", err, tt.want)
			}
		})
	}
}

func TestEndpointStringIsNotUDP(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	ep := NewEndpoint(a)
	defer ep.Close()
	if _, err := netip.ParseAddrPort(ep.DstToString()); err == nil {
		t.Fatalf("DstToString %q parses as a UDP endpoint", ep.DstToString())
	}
}

func TestEndpointConcurrentSend(t *testing.T) {
	a, b := net.Pipe()
	ep := NewEndpoint(a)
	defer ep.Close()
	const senders, per = 8, 50
	var wg sync.WaitGroup
	for s := range senders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := bytes.Repeat([]byte{byte(s + 1)}, 100+s)
			for range per {
				if err := ep.Send([][]byte{p}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, MaxFrame)
		for range senders * per {
			n, err := ReadFrame(b, buf)
			if err != nil {
				t.Error(err)
				return
			}
			s := int(buf[0]) - 1
			if n != 100+s || !bytes.Equal(buf[:n], bytes.Repeat(buf[:1], n)) {
				t.Errorf("interleaved frame: len %d first %d", n, buf[0])
				return
			}
		}
	}()
	wg.Wait()
	<-done
	b.Close()
}

func TestEndpointCloseSignalsDone(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	ep := NewEndpoint(a)
	select {
	case <-ep.Done():
		t.Fatal("done before close")
	default:
	}
	_ = ep.Close()
	_ = ep.Close() // idempotent
	<-ep.Done()
	if err := ep.Send([][]byte{{1}}); err == nil {
		t.Fatal("send after close succeeded")
	}
}
