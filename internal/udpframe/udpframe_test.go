package udpframe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
)

func TestWriteReadDatagramRoundTrip(t *testing.T) {
	maxPayload := make([]byte, api.BrokerMaxDatagram)
	for i := range maxPayload {
		maxPayload[i] = byte(i)
	}

	tests := []struct {
		name     string
		payloads [][]byte
	}{
		{
			name:     "single small datagram",
			payloads: [][]byte{[]byte("hello udp")},
		},
		{
			name:     "zero length datagram",
			payloads: [][]byte{{}},
		},
		{
			name:     "max length datagram",
			payloads: [][]byte{maxPayload},
		},
		{
			name:     "multiple mixed datagrams",
			payloads: [][]byte{{}, []byte("one"), maxPayload, []byte("last")},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var wire bytes.Buffer
			for i, p := range tc.payloads {
				if err := WriteDatagram(&wire, p); err != nil {
					t.Fatalf("WriteDatagram[%d]: %v", i, err)
				}
			}

			buf := make([]byte, api.BrokerMaxDatagram)
			for i, want := range tc.payloads {
				n, err := ReadDatagram(&wire, buf)
				if err != nil {
					t.Fatalf("ReadDatagram[%d]: %v", i, err)
				}
				if !bytes.Equal(buf[:n], want) {
					t.Fatalf("ReadDatagram[%d] = %d bytes, want %d bytes", i, n, len(want))
				}
			}
			if n, err := ReadDatagram(&wire, buf); !errors.Is(err, io.EOF) || n != 0 {
				t.Fatalf("trailing ReadDatagram = (%d, %v), want (0, io.EOF)", n, err)
			}
		})
	}
}

func TestWriteDatagramErrors(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
		wantErr error
	}{
		{
			name:    "one byte over limit",
			payload: make([]byte, api.BrokerMaxDatagram+1),
			wantErr: ErrDatagramTooLarge,
		},
		{
			name:    "well over uint16 limit",
			payload: make([]byte, 70000),
			wantErr: ErrDatagramTooLarge,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var wire bytes.Buffer
			err := WriteDatagram(&wire, tc.payload)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("WriteDatagram err = %v, want %v", err, tc.wantErr)
			}
			if wire.Len() != 0 {
				t.Fatalf("over-limit write emitted %d bytes", wire.Len())
			}
		})
	}
}

func TestReadDatagramErrors(t *testing.T) {
	overLimit := make([]byte, 2)
	binary.BigEndian.PutUint16(overLimit, api.BrokerMaxDatagram+1)

	maxUint16 := []byte{0xff, 0xff}

	tests := []struct {
		name    string
		wire    []byte
		bufLen  int
		wantErr error
	}{
		{
			name:    "clean EOF",
			wire:    nil,
			bufLen:  api.BrokerMaxDatagram,
			wantErr: io.EOF,
		},
		{
			name:    "truncated header (1 byte)",
			wire:    []byte{0x00},
			bufLen:  api.BrokerMaxDatagram,
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:    "truncated body (0 bytes after non-zero length)",
			wire:    []byte{0x00, 0x05},
			bufLen:  api.BrokerMaxDatagram,
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:    "truncated body (partial payload)",
			wire:    []byte{0x00, 0x05, 'a', 'b', 'c'},
			bufLen:  api.BrokerMaxDatagram,
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:    "over-limit length",
			wire:    append(overLimit, make([]byte, 16)...),
			bufLen:  api.BrokerMaxDatagram,
			wantErr: ErrDatagramTooLarge,
		},
		{
			name:    "max uint16 length",
			wire:    maxUint16,
			bufLen:  api.BrokerMaxDatagram,
			wantErr: ErrDatagramTooLarge,
		},
		{
			name:    "caller buffer too small",
			wire:    []byte{0x00, 0x04, 'a', 'b', 'c', 'd'},
			bufLen:  2,
			wantErr: io.ErrShortBuffer,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			buf := make([]byte, tc.bufLen)
			n, err := ReadDatagram(bytes.NewReader(tc.wire), buf)
			if !errors.Is(err, tc.wantErr) || n != 0 {
				t.Fatalf("ReadDatagram = (%d, %v), want (0, %v)", n, err, tc.wantErr)
			}
		})
	}
}
