package edge

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"slices"
	"sync"
	"time"
)

// kernelRoutes manages kernel routing table entries for routed workload subnets
// on the Edge TUN interface and remote devices on the backbone TUN interface.
type kernelRoutes struct {
	mu        sync.Mutex
	tunName   string
	bbTunName string
	ipv6      bool
	log       *slog.Logger
	runner    func(ctx context.Context, args ...string) error
	installed map[netip.Prefix]string // prefix -> interface name
}

func newKernelRoutes(tunName string, log *slog.Logger) *kernelRoutes {
	if log == nil {
		log = slog.Default()
	}
	return &kernelRoutes{
		tunName:   tunName,
		log:       log,
		runner:    defaultIPRunner,
		installed: make(map[netip.Prefix]string),
	}
}

func (kr *kernelRoutes) setBackboneTUN(name string) {
	kr.mu.Lock()
	kr.bbTunName = name
	kr.mu.Unlock()
}

func defaultIPRunner(ctx context.Context, args ...string) error {
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, "ip", args...).CombinedOutput() //nolint:gosec // G204: fixed binary; args from Edge config and validated prefixes
	if err != nil {
		return fmt.Errorf("ip %v: %w: %s", args, err, bytes.TrimSpace(out))
	}
	return nil
}

// sync reconciles installed kernel routes on kr.tunName with the union of wanted prefixes.
// IPv6 prefixes are managed only when ipv6 is true.
func (kr *kernelRoutes) sync(ctx context.Context, want []netip.Prefix) {
	kr.mu.Lock()
	tun := kr.tunName
	kr.mu.Unlock()
	if tun == "" {
		return
	}
	m := make(map[netip.Prefix]string, len(want))
	for _, p := range want {
		if p.IsValid() {
			m[p.Masked()] = tun
		}
	}
	kr.syncDevices(ctx, m)
}

// syncDevices reconciles installed kernel routes across interfaces (prefix -> device name).
// A prefix whose target interface changed is replaced atomically on the new interface.
// IPv6 prefixes are managed only when ipv6 is true.
func (kr *kernelRoutes) syncDevices(ctx context.Context, want map[netip.Prefix]string) {
	kr.mu.Lock()
	defer kr.mu.Unlock()

	wantSet := make(map[netip.Prefix]string, len(want))
	for p, dev := range want {
		if !p.IsValid() || dev == "" {
			continue
		}
		if p.Addr().Is4() || (kr.ipv6 && p.Addr().Is6() && !p.Addr().Is4In6()) {
			wantSet[p.Masked()] = dev
		}
	}

	if kr.installed == nil {
		kr.installed = make(map[netip.Prefix]string)
	}

	var toAdd, toDel []netip.Prefix
	for p, dev := range wantSet {
		if kr.installed[p] != dev {
			toAdd = append(toAdd, p)
		}
	}
	for p := range kr.installed {
		if _, ok := wantSet[p]; !ok {
			toDel = append(toDel, p)
		}
	}

	cmpPrefix := func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(a.Bits(), b.Bits())
	}
	slices.SortFunc(toAdd, cmpPrefix)
	slices.SortFunc(toDel, cmpPrefix)

	run := kr.runner
	if run == nil {
		run = defaultIPRunner
	}

	routeArgs := func(op string, p netip.Prefix, dev string) []string {
		if p.Addr().Is6() {
			return []string{"-6", "route", op, p.String(), "dev", dev}
		}
		return []string{"route", op, p.String(), "dev", dev}
	}

	for _, p := range toAdd {
		dev := wantSet[p]
		if err := run(ctx, routeArgs("replace", p, dev)...); err != nil {
			if kr.log != nil {
				kr.log.Error("kernel route replace failed", "prefix", p, "dev", dev, "err", err)
			}
			continue
		}
		kr.installed[p] = dev
	}

	for _, p := range toDel {
		dev := kr.installed[p]
		if err := run(ctx, routeArgs("del", p, dev)...); err != nil {
			if kr.log != nil {
				kr.log.Error("kernel route del failed", "prefix", p, "dev", dev, "err", err)
			}
			continue
		}
		delete(kr.installed, p)
	}
}

// Sync aliases sync for external or test callers.
func (kr *kernelRoutes) Sync(ctx context.Context, want []netip.Prefix) {
	kr.sync(ctx, want)
}
