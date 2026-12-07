//go:build linux

package edge

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func buildTestCmsg(level, typ int32, data []byte) []byte {
	b := make([]byte, unix.CmsgSpace(len(data)))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level = level
	h.Type = typ
	h.SetLen(unix.CmsgLen(len(data)))
	copy(b[unix.CmsgLen(0):], data)
	return b
}

func TestParseOrigDstOOB(t *testing.T) {
	// IPv4 sockaddr_in: 100.96.0.7:53
	sa4 := make([]byte, 16)
	binary.NativeEndian.PutUint16(sa4[0:2], unix.AF_INET)
	binary.BigEndian.PutUint16(sa4[2:4], 53)
	copy(sa4[4:8], []byte{100, 96, 0, 7})

	// IPv6 sockaddr_in6: [fd7a:5a5e:5::6460:7]:5060
	sa6 := make([]byte, 28)
	binary.NativeEndian.PutUint16(sa6[0:2], unix.AF_INET6)
	binary.BigEndian.PutUint16(sa6[2:4], 5060)
	ip6 := netip.MustParseAddr("fd7a:5a5e:5::6460:7").As16()
	copy(sa6[8:24], ip6[:])

	// Wrong family in IPv4 cmsg.
	badFamily := append([]byte(nil), sa4...)
	binary.NativeEndian.PutUint16(badFamily[0:2], unix.AF_INET6)

	tests := []struct {
		name    string
		oob     []byte
		want    netip.AddrPort
		wantErr bool
	}{
		{
			name: "ipv4 origdst",
			oob:  buildTestCmsg(unix.SOL_IP, unix.IP_ORIGDSTADDR, sa4),
			want: netip.MustParseAddrPort("100.96.0.7:53"),
		},
		{
			name: "ipv6 origdst",
			oob:  buildTestCmsg(unix.SOL_IPV6, unix.IPV6_ORIGDSTADDR, sa6),
			want: netip.MustParseAddrPort("[fd7a:5a5e:5::6460:7]:5060"),
		},
		{
			name:    "empty oob",
			oob:     nil,
			wantErr: true,
		},
		{
			name:    "unrelated cmsg",
			oob:     buildTestCmsg(unix.SOL_IP, unix.IP_TTL, []byte{64, 0, 0, 0}),
			wantErr: true,
		},
		{
			name:    "wrong family",
			oob:     buildTestCmsg(unix.SOL_IP, unix.IP_ORIGDSTADDR, badFamily),
			wantErr: true,
		},
		{
			name:    "truncated sockaddr4",
			oob:     buildTestCmsg(unix.SOL_IP, unix.IP_ORIGDSTADDR, sa4[:6]),
			wantErr: true,
		},
		{
			name:    "truncated sockaddr6",
			oob:     buildTestCmsg(unix.SOL_IPV6, unix.IPV6_ORIGDSTADDR, sa6[:16]),
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseOrigDstOOB(tc.oob)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseOrigDstOOB() = %v, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseOrigDstOOB(): %v", err)
			}
			if got != tc.want {
				t.Fatalf("parseOrigDstOOB() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestListenTPROXYUDPLinux(t *testing.T) {
	pc, err := listenTPROXYUDP(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skip("requires CAP_NET_ADMIN")
		}
		t.Fatalf("listenTPROXYUDP: %v", err)
	}
	_ = pc.Close()
}
