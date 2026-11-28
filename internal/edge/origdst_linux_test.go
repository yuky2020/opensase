//go:build linux

package edge

import (
	"encoding/binary"
	"net/netip"
	"syscall"
	"testing"
)

func TestSockaddr6(t *testing.T) {
	be := func(port uint16) uint16 { // the kernel stores the port in network byte order
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], port)
		return binary.NativeEndian.Uint16(b[:])
	}
	addr := netip.MustParseAddr("2001:db8::1")
	tests := []struct {
		name    string
		sa      syscall.RawSockaddrInet6
		want    netip.AddrPort
		wantErr bool
	}{
		{"https", syscall.RawSockaddrInet6{Family: syscall.AF_INET6, Port: be(443), Addr: addr.As16()}, netip.AddrPortFrom(addr, 443), false},
		{"high port", syscall.RawSockaddrInet6{Family: syscall.AF_INET6, Port: be(51820), Addr: addr.As16()}, netip.AddrPortFrom(addr, 51820), false},
		{"wrong family", syscall.RawSockaddrInet6{Family: syscall.AF_INET, Port: be(443)}, netip.AddrPort{}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := sockaddr6(&tc.sa)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}
