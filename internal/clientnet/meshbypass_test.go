package clientnet

import (
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
)

func TestMeshBypassRefCount(t *testing.T) {
	v4 := netip.MustParseAddr("198.51.100.10")
	mappedV4 := netip.MustParseAddr("::ffff:198.51.100.10")
	v6 := netip.MustParseAddr("2001:db8::10")
	otherV4 := netip.MustParseAddr("203.0.113.20")

	type op struct {
		add     bool
		addr    netip.Addr
		failAdd bool
		wantErr bool
	}

	tests := []struct {
		name     string
		ops      []op
		wantAdds []netip.Addr
		wantDels []netip.Addr
	}{
		{
			name: "single IPv4 add and remove",
			ops: []op{
				{add: true, addr: v4},
				{add: false, addr: v4},
			},
			wantAdds: []netip.Addr{v4},
			wantDels: []netip.Addr{v4},
		},
		{
			name: "multiple adds install once and delete only on last remove",
			ops: []op{
				{add: true, addr: v4},
				{add: true, addr: v4},
				{add: true, addr: v4},
				{add: false, addr: v4},
				{add: false, addr: v4},
				{add: false, addr: v4},
				{add: false, addr: v4}, // extra remove is a no-op
			},
			wantAdds: []netip.Addr{v4},
			wantDels: []netip.Addr{v4},
		},
		{
			name: "IPv4-mapped IPv6 unmaps and shares reference count with IPv4",
			ops: []op{
				{add: true, addr: mappedV4},
				{add: true, addr: v4},
				{add: false, addr: mappedV4},
				{add: false, addr: v4},
			},
			wantAdds: []netip.Addr{v4},
			wantDels: []netip.Addr{v4},
		},
		{
			name: "IPv6 public address add and remove",
			ops: []op{
				{add: true, addr: v6},
				{add: true, addr: v6},
				{add: false, addr: v6},
				{add: false, addr: v6},
			},
			wantAdds: []netip.Addr{v6},
			wantDels: []netip.Addr{v6},
		},
		{
			name: "add failure leaves no reference and allows subsequent add",
			ops: []op{
				{add: true, addr: v4, failAdd: true, wantErr: true},
				{add: false, addr: v4},
				{add: true, addr: v4},
				{add: false, addr: v4},
			},
			wantAdds: []netip.Addr{v4, v4},
			wantDels: []netip.Addr{v4},
		},
		{
			name: "re-adding after last remove installs again",
			ops: []op{
				{add: true, addr: v4},
				{add: false, addr: v4},
				{add: true, addr: v4},
				{add: false, addr: v4},
			},
			wantAdds: []netip.Addr{v4, v4},
			wantDels: []netip.Addr{v4, v4},
		},
		{
			name: "remove unknown address does nothing",
			ops: []op{
				{add: true, addr: v4},
				{add: false, addr: otherV4},
				{add: false, addr: v4},
			},
			wantAdds: []netip.Addr{v4},
			wantDels: []netip.Addr{v4},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var b MeshBypass
			var adds, dels []netip.Addr
			var nextErr error

			b.set(
				func(a netip.Addr) error {
					adds = append(adds, a)
					return nextErr
				},
				func(a netip.Addr) {
					dels = append(dels, a)
				},
			)

			for i, o := range tc.ops {
				if o.failAdd {
					nextErr = errors.New("simulated add failure")
				} else {
					nextErr = nil
				}
				if o.add {
					err := b.Add(o.addr)
					if (err != nil) != o.wantErr {
						t.Fatalf("op %d Add(%s): err = %v, wantErr = %v", i, o.addr, err, o.wantErr)
					}
				} else {
					b.Remove(o.addr)
				}
			}

			if !slices.Equal(adds, tc.wantAdds) {
				t.Errorf("adds = %v, want %v", adds, tc.wantAdds)
			}
			if !slices.Equal(dels, tc.wantDels) {
				t.Errorf("dels = %v, want %v", dels, tc.wantDels)
			}
		})
	}
}

func TestMeshBypassRefusedAddresses(t *testing.T) {
	tests := []struct {
		name string
		addr netip.Addr
	}{
		{name: "invalid zero address", addr: netip.Addr{}},
		{name: "unspecified IPv4", addr: netip.MustParseAddr("0.0.0.0")},
		{name: "unspecified IPv6", addr: netip.MustParseAddr("::")},
		{name: "IPv4-mapped unspecified", addr: netip.MustParseAddr("::ffff:0.0.0.0")},
		{name: "loopback IPv4", addr: netip.MustParseAddr("127.0.0.1")},
		{name: "loopback IPv6", addr: netip.MustParseAddr("::1")},
		{name: "IPv4-mapped loopback", addr: netip.MustParseAddr("::ffff:127.0.0.1")},
		{name: "link-local IPv4", addr: netip.MustParseAddr("169.254.1.1")},
		{name: "link-local IPv6", addr: netip.MustParseAddr("fe80::1")},
		{name: "zoned link-local IPv6", addr: netip.MustParseAddr("fe80::1%eth0")},
		{name: "zoned global IPv6", addr: netip.MustParseAddr("2001:db8::1%eth0")},
		{name: "multicast IPv4", addr: netip.MustParseAddr("224.0.0.1")},
		{name: "multicast IPv4 admin", addr: netip.MustParseAddr("239.1.2.3")},
		{name: "multicast IPv6 link-local", addr: netip.MustParseAddr("ff02::1")},
		{name: "multicast IPv6 global", addr: netip.MustParseAddr("ff0e::1")},
		{name: "tunnel IPv4 start", addr: netip.MustParseAddr("100.64.0.1")},
		{name: "tunnel IPv4 end", addr: netip.MustParseAddr("100.127.255.254")},
		{name: "IPv4-mapped tunnel IPv4", addr: netip.MustParseAddr("::ffff:100.64.0.2")},
		{name: "tunnel IPv6", addr: netip.MustParseAddr("fd7a:5a5e::1")},
		{name: "tunnel IPv6 /32 subnet", addr: netip.MustParseAddr("fd7a:5a5e:ffff::1")},
		{name: "synthetic prefix start", addr: netip.MustParseAddr("100.96.0.1")},
		{name: "synthetic prefix end", addr: netip.MustParseAddr("100.111.255.254")},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var b MeshBypass
			addCalls := 0
			delCalls := 0
			b.set(
				func(netip.Addr) error {
					addCalls++
					return nil
				},
				func(netip.Addr) {
					delCalls++
				},
			)

			if err := b.Add(tc.addr); err == nil {
				t.Fatalf("Add(%s) succeeded, want error", tc.addr)
			}
			if addCalls != 0 {
				t.Errorf("add called %d times for refused address %s, want 0", addCalls, tc.addr)
			}
			b.Remove(tc.addr)
			if delCalls != 0 {
				t.Errorf("del called %d times for refused address %s, want 0", delCalls, tc.addr)
			}
		})
	}
}

func TestMeshBypassInertAndClear(t *testing.T) {
	v4 := netip.MustParseAddr("198.51.100.10")
	v6 := netip.MustParseAddr("2001:db8::10")

	t.Run("nil receiver is inert", func(t *testing.T) {
		var b *MeshBypass
		if err := b.Add(v4); err != nil {
			t.Fatalf("nil Add: %v", err)
		}
		b.Remove(v4)
		b.clear()
	})

	t.Run("inert before set records nothing", func(t *testing.T) {
		var b MeshBypass
		if err := b.Add(v4); err != nil {
			t.Fatalf("inert Add: %v", err)
		}
		b.Remove(v4)

		addCalls := 0
		delCalls := 0
		b.set(
			func(netip.Addr) error {
				addCalls++
				return nil
			},
			func(netip.Addr) {
				delCalls++
			},
		)

		b.Remove(v4)
		b.clear()
		if addCalls != 0 || delCalls != 0 {
			t.Fatalf("got addCalls=%d delCalls=%d, want 0, 0", addCalls, delCalls)
		}
	})

	t.Run("clear deletes all installed routes once and goes inert", func(t *testing.T) {
		var b MeshBypass
		var adds, dels []netip.Addr
		b.set(
			func(a netip.Addr) error {
				adds = append(adds, a)
				return nil
			},
			func(a netip.Addr) {
				dels = append(dels, a)
			},
		)

		if err := b.Add(v4); err != nil {
			t.Fatalf("Add(v4) 1: %v", err)
		}
		if err := b.Add(v4); err != nil {
			t.Fatalf("Add(v4) 2: %v", err)
		}
		if err := b.Add(v6); err != nil {
			t.Fatalf("Add(v6): %v", err)
		}

		b.clear()
		slices.SortFunc(dels, func(a, b netip.Addr) int { return a.Compare(b) })
		wantDels := []netip.Addr{v4, v6}
		slices.SortFunc(wantDels, func(a, b netip.Addr) int { return a.Compare(b) })
		if !slices.Equal(dels, wantDels) {
			t.Fatalf("clear dels = %v, want %v", dels, wantDels)
		}

		// Second clear and subsequent Add/Remove must be inert.
		b.clear()
		if err := b.Add(v4); err != nil {
			t.Fatalf("Add after clear: %v", err)
		}
		b.Remove(v4)
		if len(adds) != 2 {
			t.Errorf("adds = %v, want 2 total", adds)
		}
		if len(dels) != 2 {
			t.Errorf("dels = %v, want 2 total", dels)
		}
	})
}

func TestMeshBypassConcurrent(t *testing.T) {
	addrs := []netip.Addr{
		netip.MustParseAddr("198.51.100.1"),
		netip.MustParseAddr("::ffff:198.51.100.1"),
		netip.MustParseAddr("198.51.100.2"),
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("2001:db8::2"),
	}

	tests := []struct {
		name           string
		clearMidFlight bool
	}{
		{name: "concurrent add and remove", clearMidFlight: false},
		{name: "concurrent add, remove, and clear", clearMidFlight: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var b MeshBypass
			var mu sync.Mutex
			active := make(map[netip.Addr]bool)
			var dupAdd, missingDel int

			b.set(
				func(a netip.Addr) error {
					mu.Lock()
					if active[a] {
						dupAdd++
					}
					active[a] = true
					mu.Unlock()
					return nil
				},
				func(a netip.Addr) {
					mu.Lock()
					if !active[a] {
						missingDel++
					}
					delete(active, a)
					mu.Unlock()
				},
			)

			var wg sync.WaitGroup
			for g := range 8 {
				wg.Add(1)
				go func(id int) {
					defer wg.Done()
					for i := range 100 {
						a := addrs[(id+i)%len(addrs)]
						if err := b.Add(a); err != nil {
							t.Errorf("Add(%s): %v", a, err)
							return
						}
						b.Remove(a)
					}
				}(g)
			}
			if tc.clearMidFlight {
				wg.Add(1)
				go func() {
					defer wg.Done()
					b.clear()
				}()
			}
			wg.Wait()
			b.clear()

			mu.Lock()
			defer mu.Unlock()
			if dupAdd != 0 || missingDel != 0 {
				t.Errorf("route accounting errors: dupAdd=%d missingDel=%d", dupAdd, missingDel)
			}
			if len(active) != 0 {
				t.Errorf("leaked active routes after teardown: %v", active)
			}
		})
	}
}
