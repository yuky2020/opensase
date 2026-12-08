package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yuky2020/opensase/internal/clientnet"
)

const (
	wanMaxUplinks    = 2
	wanProbeInterval = 2 * time.Second
	wanProbeTimeout  = 1 * time.Second
	wanDownThreshold = 3
	wanUpThreshold   = 5
)

// uplinkStatus is the JSON body returned by GET /uplinks (ADR-0052).
type uplinkStatus struct {
	Active  string             `json:"active"`
	Uplinks []uplinkItemStatus `json:"uplinks"`
}

type uplinkItemStatus struct {
	Dev string `json:"dev"`
	Up  bool   `json:"up"`
}

func validWANIface(name string) bool {
	if len(name) == 0 || len(name) > 15 || name[0] == '-' {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '@' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// parseWAN parses -wan: up to 2 comma-separated iface[=ipv4-gw] entries in priority order.
func parseWAN(s string) ([]clientnet.Uplink, error) {
	seen := make(map[string]bool)
	var out []clientnet.Uplink
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		dev, gwStr, hasEQ := strings.Cut(f, "=")
		dev = strings.TrimSpace(dev)
		gwStr = strings.TrimSpace(gwStr)
		if !validWANIface(dev) {
			return nil, fmt.Errorf("-wan: invalid interface %q", dev)
		}
		if seen[dev] {
			return nil, fmt.Errorf("-wan: duplicate interface %q", dev)
		}
		var gw netip.Addr
		if hasEQ {
			if gwStr == "" {
				return nil, fmt.Errorf("-wan: %q has empty next hop", f)
			}
			a, err := netip.ParseAddr(gwStr)
			if err != nil {
				return nil, fmt.Errorf("-wan: %q: %w", f, err)
			}
			if !a.Is4() || a.Zone() != "" {
				return nil, fmt.Errorf("-wan: %q: next hop must be an IPv4 address (IPv4 only)", f)
			}
			if a.IsUnspecified() {
				return nil, fmt.Errorf("-wan: %q: next hop must not be unspecified", f)
			}
			gw = a
		}
		seen[dev] = true
		out = append(out, clientnet.Uplink{Dev: dev, GW: gw})
	}
	if len(out) == 0 {
		return nil, errors.New("-wan: no uplink given")
	}
	if len(out) > wanMaxUplinks {
		return nil, fmt.Errorf("-wan: at most %d uplinks are supported", wanMaxUplinks)
	}
	return out, nil
}

type prober interface {
	Probe(ctx context.Context, uplink int) error
}

type switcher interface {
	Switch(ctx context.Context, uplink int) error
}

type wanTicker interface {
	Chan() <-chan time.Time
	Stop()
}

type wanClock interface {
	NewTicker(d time.Duration) wanTicker
}

type realWANClock struct{}

func (realWANClock) NewTicker(d time.Duration) wanTicker {
	return realWANTicker{t: time.NewTicker(d)}
}

type realWANTicker struct{ t *time.Ticker }

func (r realWANTicker) Chan() <-chan time.Time { return r.t.C }
func (r realWANTicker) Stop()                  { r.t.Stop() }

type uplinkHealth struct {
	up         bool
	consecFail int
	consecOK   int
}

// wanMonitor tracks uplink health with hysteresis and switches the active uplink in
// priority order (ADR-0052). All I/O is injected via prober, switcher, and clock.
type wanMonitor struct {
	uplinks  []clientnet.Uplink
	prober   prober
	switcher switcher
	clock    wanClock
	interval time.Duration
	log      *slog.Logger
	onStep   func() // optional test hook called after each tick finishes

	mu     sync.Mutex
	active int
	states []uplinkHealth
}

func newWANMonitor(uplinks []clientnet.Uplink, p prober, s switcher, c wanClock, log *slog.Logger) *wanMonitor {
	if c == nil {
		c = realWANClock{}
	}
	if log == nil {
		log = slog.Default()
	}
	states := make([]uplinkHealth, len(uplinks))
	for i := range states {
		states[i].up = true
	}
	return &wanMonitor{
		uplinks:  append([]clientnet.Uplink(nil), uplinks...),
		prober:   p,
		switcher: s,
		clock:    c,
		interval: wanProbeInterval,
		log:      log,
		active:   0,
		states:   states,
	}
}

func (m *wanMonitor) run(ctx context.Context) {
	t := m.clock.NewTicker(m.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.Chan():
			m.step(ctx)
			if m.onStep != nil {
				m.onStep()
			}
		}
	}
}

func (m *wanMonitor) step(ctx context.Context) {
	errs := make([]error, len(m.uplinks))
	var wg sync.WaitGroup
	for i := range m.uplinks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = m.prober.Probe(ctx, i)
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}

	type stateChange struct {
		dev string
		up  bool
		err error
	}
	var changes []stateChange

	m.mu.Lock()
	for i, err := range errs {
		st := &m.states[i]
		if err == nil {
			st.consecFail = 0
			st.consecOK++
			if !st.up && st.consecOK >= wanUpThreshold {
				st.up = true
				changes = append(changes, stateChange{dev: m.uplinks[i].Dev, up: true})
			}
		} else {
			st.consecOK = 0
			st.consecFail++
			if st.up && st.consecFail >= wanDownThreshold {
				st.up = false
				changes = append(changes, stateChange{dev: m.uplinks[i].Dev, up: false, err: err})
			}
		}
	}
	prev := m.active
	desired := prev
	for i, st := range m.states {
		if st.up {
			desired = i
			break
		}
	}
	m.mu.Unlock()

	for _, ch := range changes {
		if ch.up {
			m.log.Info("uplink recovered", "dev", ch.dev)
		} else {
			m.log.Warn("uplink down", "dev", ch.dev, "err", ch.err)
		}
	}

	if desired == prev {
		return
	}
	if err := m.switcher.Switch(ctx, desired); err != nil {
		m.log.Warn("uplink switch failed; will retry",
			"from", m.uplinks[prev].Dev, "to", m.uplinks[desired].Dev, "err", err)
		return
	}
	m.mu.Lock()
	m.active = desired
	m.mu.Unlock()
	m.log.Warn("uplink switched", "from", m.uplinks[prev].Dev, "to", m.uplinks[desired].Dev)
}

func (m *wanMonitor) Status() uplinkStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	items := make([]uplinkItemStatus, len(m.uplinks))
	for i, u := range m.uplinks {
		items[i] = uplinkItemStatus{Dev: u.Dev, Up: m.states[i].up}
	}
	var active string
	if m.active >= 0 && m.active < len(m.uplinks) {
		active = m.uplinks[m.active].Dev
	}
	return uplinkStatus{Active: active, Uplinks: items}
}

type wanEngine interface {
	ProbeTarget() string
	SendKeepalives()
}

type routeWANSwitcher struct {
	uplinks      []clientnet.Uplink
	bypass       []netip.Addr
	useMeshTable bool
	eng          wanEngine
}

func (s *routeWANSwitcher) Switch(ctx context.Context, uplink int) error {
	if err := clientnet.WANSwitch(ctx, s.uplinks[uplink], s.bypass, s.useMeshTable); err != nil {
		return err
	}
	s.eng.SendKeepalives()
	return nil
}

type tcpWANProber struct {
	uplinks []clientnet.Uplink
	target  func() string

	mu       sync.Mutex
	resolved map[string]string
}

func (p *tcpWANProber) dialAddr(ctx context.Context, rawTarget string) (string, error) {
	host, port, err := net.SplitHostPort(rawTarget)
	if err != nil {
		return "", fmt.Errorf("invalid probe target %q: %w", rawTarget, err)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap().WithZone("")
		if !a.Is4() {
			return "", fmt.Errorf("probe target %q is not IPv4", rawTarget)
		}
		return net.JoinHostPort(a.String(), port), nil
	}
	p.mu.Lock()
	ip := p.resolved[host]
	p.mu.Unlock()
	if ip != "" {
		return net.JoinHostPort(ip, port), nil
	}
	for _, a := range clientnet.ResolveBypass(ctx, []string{host}) {
		if a.Is4() {
			ip = a.String()
			p.mu.Lock()
			if p.resolved == nil {
				p.resolved = make(map[string]string)
			}
			p.resolved[host] = ip
			p.mu.Unlock()
			return net.JoinHostPort(ip, port), nil
		}
	}
	return rawTarget, nil
}

func (p *tcpWANProber) Probe(ctx context.Context, uplink int) error {
	rawTarget := p.target()
	if rawTarget == "" {
		return errors.New("no probe target")
	}
	pctx, cancel := context.WithTimeout(ctx, wanProbeTimeout)
	defer cancel()
	addr, err := p.dialAddr(pctx, rawTarget)
	if err != nil {
		return err
	}
	d := net.Dialer{
		Timeout: wanProbeTimeout,
		Control: clientnet.WANDialControl(clientnet.WANMarkBase+uint32(uplink), p.uplinks[uplink].Dev),
	}
	conn, err := d.DialContext(pctx, "tcp4", addr)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// resolveHostIPv4 resolves hostnames to their first IPv4 address before tunnel DNS takes
// over, so standby uplink probes still have a target IP when the primary uplink is down.
func resolveHostIPv4(ctx context.Context, hosts []string) map[string]string {
	out := make(map[string]string)
	for _, h := range hosts {
		if h == "" {
			continue
		}
		if _, err := netip.ParseAddr(h); err == nil {
			continue
		}
		if _, ok := out[h]; ok {
			continue
		}
		for _, a := range clientnet.ResolveBypass(ctx, []string{h}) {
			if a.Is4() {
				out[h] = a.String()
				break
			}
		}
	}
	return out
}

// mergeIPv4Literals appends valid IPv4 literals from hosts that are not already in addrs.
func mergeIPv4Literals(addrs []netip.Addr, hosts []string) []netip.Addr {
	seen := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		a = a.Unmap().WithZone("")
		if a.IsValid() && a.Is4() {
			seen[a] = true
		}
	}
	for _, h := range hosts {
		a, err := netip.ParseAddr(h)
		if err != nil {
			continue
		}
		a = a.Unmap().WithZone("")
		if !a.IsValid() || !a.Is4() || seen[a] {
			continue
		}
		seen[a] = true
		addrs = append(addrs, a)
	}
	return addrs
}

// strictRPFilter returns the uplinks whose effective IPv4 reverse path filter is strict (1).
// The kernel uses the higher of conf/all and conf/<dev>; strict mode drops the replies to
// probes on the standby uplink, because the main table reaches the Edge via the active one.
func strictRPFilter(uplinks []clientnet.Uplink, read func(string) ([]byte, error)) []string {
	val := func(name string) int {
		b, err := read("/proc/sys/net/ipv4/conf/" + name + "/rp_filter")
		if err != nil {
			return 0
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			return 0
		}
		return n
	}
	all := val("all")
	var out []string
	for _, u := range uplinks {
		if max(all, val(u.Dev)) == 1 {
			out = append(out, u.Dev)
		}
	}
	return out
}

// startWAN installs per-uplink routing tables and probe rules, switches to uplink 0,
// and starts the background failover monitor until ctx is done or cleanup is called.
func startWAN(ctx context.Context, uplinks []clientnet.Uplink, bypass []netip.Addr, resolved map[string]string, useMeshTable bool, eng wanEngine, log *slog.Logger) (*wanMonitor, func(), error) {
	if devs := strictRPFilter(uplinks, os.ReadFile); len(devs) > 0 {
		log.Warn("strict reverse path filter on uplinks: standby probes will fail; set net.ipv4.conf.<dev>.rp_filter=2 (and conf.all.rp_filter to 0 or 2)", "uplinks", devs)
	}
	undo, err := clientnet.WANSetup(ctx, uplinks)
	if err != nil {
		return nil, nil, fmt.Errorf("multi-WAN setup: %w", err)
	}
	sw := &routeWANSwitcher{
		uplinks:      uplinks,
		bypass:       bypass,
		useMeshTable: useMeshTable,
		eng:          eng,
	}
	if err := sw.Switch(ctx, 0); err != nil {
		undo()
		return nil, nil, fmt.Errorf("multi-WAN initial switch to %s: %w", uplinks[0].Dev, err)
	}
	pr := &tcpWANProber{
		uplinks:  uplinks,
		target:   eng.ProbeTarget,
		resolved: resolved,
	}
	mon := newWANMonitor(uplinks, pr, sw, realWANClock{}, log)
	monCtx, monCancel := context.WithCancel(ctx) //nolint:gosec // G118: cancelled by the returned cleanup function
	done := make(chan struct{})
	go func() {
		defer close(done)
		mon.run(monCtx)
	}()
	log.Info("multi-WAN active", "active", uplinks[0].Dev, "uplinks", len(uplinks))
	cleanup := func() {
		monCancel()
		<-done
		undo()
	}
	return mon, cleanup, nil
}
