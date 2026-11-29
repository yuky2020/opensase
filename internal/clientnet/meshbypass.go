package clientnet

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

var (
	meshBypassTunnelV4  = netip.MustParsePrefix("100.64.0.0/10")
	meshBypassTunnelV6  = netip.MustParsePrefix("fd7a:5a5e::/32")
	meshBypassSynthetic = netip.MustParsePrefix("100.96.0.0/12")
)

// MeshBypass keeps host routes outside the tunnel for direct-link peers' public addresses
// (ADR-0034, Windows). Configure sets the add/del functions on Windows; elsewhere it stays
// inert and Add/Remove do nothing. Safe for concurrent use.
type MeshBypass struct {
	mu   sync.Mutex
	add  func(netip.Addr) error
	del  func(netip.Addr)
	refs map[netip.Addr]int
}

// Add installs a physical host route for a if not already present and increments its
// reference count. IPv4-mapped IPv6 addresses are unmapped. Addresses that are invalid,
// zoned, unspecified, loopback, link-local, multicast, or inside the tunnel/synthetic
// prefixes are refused. When MeshBypass has not been configured or has been cleared,
// Add does nothing and returns nil.
func (b *MeshBypass) Add(a netip.Addr) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.add == nil {
		return nil
	}
	norm, err := normalizeMeshBypassAddr(a)
	if err != nil {
		return err
	}
	if n := b.refs[norm]; n > 0 {
		b.refs[norm] = n + 1
		return nil
	}
	if err := b.add(norm); err != nil {
		return err
	}
	if b.refs == nil {
		b.refs = make(map[netip.Addr]int)
	}
	b.refs[norm] = 1
	return nil
}

// Remove drops one reference for a and deletes the physical host route when the count
// reaches zero. It does nothing when MeshBypass is inert or a is not currently routed.
func (b *MeshBypass) Remove(a netip.Addr) {
	if b == nil || !a.IsValid() || a.Zone() != "" {
		return
	}
	norm := a.Unmap()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.add == nil {
		return
	}
	n := b.refs[norm]
	if n <= 0 {
		return
	}
	if n > 1 {
		b.refs[norm] = n - 1
		return
	}
	delete(b.refs, norm)
	if b.del != nil {
		b.del(norm)
	}
}

func (b *MeshBypass) set(add func(netip.Addr) error, del func(netip.Addr)) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.add = add
	b.del = del
	if b.refs == nil {
		b.refs = make(map[netip.Addr]int)
	}
}

func (b *MeshBypass) clear() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	del := b.del
	b.add = nil
	b.del = nil
	if del != nil {
		for a := range b.refs {
			del(a)
		}
	}
	b.refs = nil
}

func normalizeMeshBypassAddr(a netip.Addr) (netip.Addr, error) {
	if !a.IsValid() {
		return netip.Addr{}, errors.New("mesh bypass: invalid address")
	}
	if a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("mesh bypass: refused zoned address %s", a)
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("mesh bypass: refused non-routable address %s", a)
	}
	if meshBypassTunnelV4.Contains(a) || meshBypassTunnelV6.Contains(a) || meshBypassSynthetic.Contains(a) {
		return netip.Addr{}, fmt.Errorf("mesh bypass: refused tunnel address %s", a)
	}
	return a, nil
}
