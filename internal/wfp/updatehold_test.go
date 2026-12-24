//go:build windows

package wfp

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestPermitLocalResolversAnyAddress(t *testing.T) {
	lan := []netip.Addr{netip.MustParseAddr("192.168.1.1")}
	tests := []struct {
		name      string
		resolvers []netip.Addr
		anyAddr   bool
		filters   int
		addresses int // address conditions in all filters
	}{
		{"only the network's resolver", lan, false, 1, 1},
		{"any resolver", nil, true, 2, 0},
		{"any resolver wins", lan, true, 2, 0},
		{"none", nil, false, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			filters, addresses := 0, 0
			add := func(_ uintptr, f *wtFwpmFilter0, _ uintptr, _ *uint64) error {
				filters++
				users := 0
				for _, c := range unsafe.Slice(f.filterCondition, f.numFilterConditions) {
					switch c.fieldKey {
					case cFWPM_CONDITION_IP_REMOTE_ADDRESS:
						addresses++
					case cFWPM_CONDITION_ALE_USER_ID:
						users++
					}
				}
				if users != 1 {
					t.Errorf("filter not limited to the DNS Client service")
				}
				return nil
			}
			bo := &baseObjects{provider: windows.GUID{Data1: 1}, filters: windows.GUID{Data1: 2}}
			if err := permitLocalResolversWith(tc.resolvers, tc.anyAddr, 0, bo, 15, add); err != nil {
				t.Fatal(err)
			}
			if filters != tc.filters || addresses != tc.addresses {
				t.Errorf("filters %d, addresses %d; want %d, %d", filters, addresses, tc.filters, tc.addresses)
			}
		})
	}
}

// The service sends the options to the process that holds the rules.
func TestOptionsJSON(t *testing.T) {
	in := Options{
		TunLUID:     1<<63 + 1,
		DNSServers:  []netip.Addr{netip.MustParseAddr("100.64.0.1")},
		Bypass:      []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		Networks:    []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
		ServicePath: `C:\Program Files\OpenSASE\opensased.exe`,
		AnyResolver: true,
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Options
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("got %+v, want %+v", out, in)
	}
}
