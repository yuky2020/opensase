package edge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Intrusion prevention on the Edge with Suricata sidecars (ADR-0046).
//
// Forwarded tunnel traffic of devices whose tenant sets TenantPolicy.IPS.Mode to "prevent"
// or "detect" is steered from position 1 of mangle/FORWARD into OPENSASE-IPS:
//   - prevent: NFQUEUE (--queue-num <q>, plus --queue-bypass unless -ips-fail-closed)
//   - detect:  NFQUEUE (--queue-num <d> --queue-bypass) to a Suricata that has only alert
//     rules, so it never drops and traffic passes when it is down. Detect does not use
//     NFLOG: common Suricata builds (for example jasonish/suricata) lack NFLOG support.
//
// Suricata writes EVE JSON over a Unix stream socket (filetype: unix_stream) to which it
// connects as a client; the Edge listens on Config.IPSEVESocket, tracks connected writers and
// periodic stats events for health, maps alert records to devices via reg.byTunnelIP,
// deduplicates identical alerts within 60 s, and emits FlowRecords with Decision.Layer="ips".

const (
	// DefaultIPSQueue is the default NFQUEUE queue number for IPS prevent mode.
	DefaultIPSQueue = 0
	// DefaultIPSDetectQueue is the default NFQUEUE queue number for IPS detect mode.
	DefaultIPSDetectQueue = 1
	// DefaultIPSEVESocket is the default Unix stream socket path for Suricata EVE JSON output.
	// It is not under /run/suricata: Suricata images declare that path as a VOLUME, which
	// hides a volume shared with the Edge.
	DefaultIPSEVESocket = "/run/opensase-ips/eve.sock"

	ipsChain           = "OPENSASE-IPS"
	ipsMaxLineBytes    = 64 << 10
	ipsDedupeWindow    = 60 * time.Second
	ipsHeartbeatWindow = 60 * time.Second
	maxIPSDedupe       = 100000
)

type ipsDevice struct {
	ip4  netip.Addr
	ip6  netip.Addr
	mode string
	// routes are the subnets behind a gateway or site device: the device's policy covers them.
	routes []netip.Prefix
}

type ipsRule struct {
	addr netip.Prefix
	mode string
}

type ipsDedupeKey struct {
	deviceID string
	sid      uint32
	dst      netip.Addr
}

// ipsState manages OPENSASE-IPS mangle steering rules and the Suricata EVE JSON reader.
type ipsState struct {
	queue       int
	detectQueue int
	failClosed  bool
	socketPath  string

	reg       *registry
	snoop     *snoop
	flows     *flowLog
	log       *slog.Logger
	now       func() time.Time
	onAlert   func(mode string)
	onDeduped func(mode string)

	natMu    sync.Mutex
	applied4 []ipsRule
	applied6 []ipsRule
	active4  string // chain in use, see swapChain
	active6  string
	warned4  bool
	warned6  bool

	writers       atomic.Int32
	lastHeartbeat atomic.Int64 // unix nanoseconds of the last EVE stats event

	dedupeMu sync.Mutex
	dedupe   map[ipsDedupeKey]time.Time
}

func newIPSState(cfg Config, reg *registry, snoop *snoop, flows *flowLog, log *slog.Logger) *ipsState {
	return &ipsState{
		queue:       cfg.IPSQueue,
		detectQueue: cfg.IPSDetectQueue,
		failClosed:  cfg.IPSFailClosed,
		socketPath:  cfg.IPSEVESocket,
		reg:         reg,
		snoop:       snoop,
		flows:       flows,
		log:         log,
		now:         time.Now,
		dedupe:      map[ipsDedupeKey]time.Time{},
	}
}

// devicePrefixes returns the addresses whose traffic is a device's: its tunnel addresses and
// the subnets routed behind it.
func devicePrefixes(ip4, ip6 netip.Addr, routes []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range []netip.Addr{ip4, ip6} {
		if a.IsValid() {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, r := range routes {
		out = append(out, r.Masked())
	}
	return out
}

// computeRules returns deterministic IPv4 and (when ipv6 is true) IPv6 steering rules for
// devices whose IPS mode is detect or prevent.
func (s *ipsState) computeRules(devices []ipsDevice, ipv6 bool) (rules4, rules6 []ipsRule) {
	for _, d := range devices {
		if d.mode != policy.IPSDetect && d.mode != policy.IPSPrevent {
			continue
		}
		for _, p := range devicePrefixes(d.ip4, d.ip6, d.routes) {
			if p.Addr().Is4() {
				rules4 = append(rules4, ipsRule{addr: p, mode: d.mode})
			} else if ipv6 {
				rules6 = append(rules6, ipsRule{addr: p, mode: d.mode})
			}
		}
	}
	cmpRule := func(a, b ipsRule) int {
		if c := a.addr.Compare(b.addr); c != 0 {
			return c
		}
		return strings.Compare(a.mode, b.mode)
	}
	slices.SortFunc(rules4, cmpRule)
	slices.SortFunc(rules6, cmpRule)
	return slices.Compact(rules4), slices.Compact(rules6) // the connectors of a site share its subnets
}

// reconcile updates the OPENSASE-IPS mangle chain for IPv4 (and IPv6 when ipv6 is true)
// only when the computed rule list changed since the last successful apply.
func (s *ipsState) reconcile(ctx context.Context, run func(context.Context, string, ...string) error, log *slog.Logger, devices []ipsDevice, ipv6 bool) {
	rules4, rules6 := s.computeRules(devices, ipv6)
	s.natMu.Lock()
	defer s.natMu.Unlock()
	s.reconcileFamily(ctx, run, log, "iptables", rules4, &s.applied4, &s.active4, &s.warned4)
	if ipv6 {
		s.reconcileFamily(ctx, run, log, "ip6tables", rules6, &s.applied6, &s.active6, &s.warned6)
	}
}

func (s *ipsState) reconcileFamily(
	ctx context.Context,
	run func(context.Context, string, ...string) error,
	log *slog.Logger,
	bin string,
	want []ipsRule,
	applied *[]ipsRule,
	active *string,
	warned *bool,
) {
	if slices.Equal(want, *applied) {
		return
	}
	ipt := func(args ...string) error {
		return run(ctx, bin, append([]string{"-w", "5", "-t", "mangle"}, args...)...)
	}
	warnOnce := func(err error) {
		if !*warned {
			*warned = true
			if log != nil {
				log.Warn("ips steering not configured; continuing without IPS packet steering", "bin", bin, "err", err)
			}
		}
	}

	qStr := strconv.Itoa(s.queue)
	dStr := strconv.Itoa(s.detectQueue)
	var rules [][]string
	for _, r := range want {
		for _, dir := range []string{"-s", "-d"} {
			args := []string{dir, r.addr.String(), "-j", "NFQUEUE", "--queue-num"}
			switch r.mode {
			case policy.IPSPrevent:
				args = append(args, qStr)
				if !s.failClosed {
					args = append(args, "--queue-bypass")
				}
			case policy.IPSDetect:
				// Always fail open: detect mode must never block traffic.
				args = append(args, dStr, "--queue-bypass")
			default:
				continue
			}
			rules = append(rules, args)
		}
	}
	if err := swapChain(ipt, "FORWARD", ipsChain, active, rules); err != nil {
		warnOnce(err)
		return
	}
	if len(want) == 0 {
		*applied = nil
	} else {
		*applied = append((*applied)[:0], want...)
	}
	*warned = false
}

// up reports whether at least one EVE writer is connected and a Suricata stats heartbeat
// arrived within the last 60 s.
func (s *ipsState) up(now time.Time) bool {
	if s == nil || s.writers.Load() <= 0 {
		return false
	}
	hb := s.lastHeartbeat.Load()
	if hb == 0 {
		return false
	}
	return now.Sub(time.Unix(0, hb)) <= ipsHeartbeatWindow
}

// sweep removes expired entries from the alert deduplication table.
func (s *ipsState) sweep(now time.Time) {
	if s == nil {
		return
	}
	s.dedupeMu.Lock()
	defer s.dedupeMu.Unlock()
	for k, last := range s.dedupe {
		if now.Sub(last) >= ipsDedupeWindow {
			delete(s.dedupe, k)
		}
	}
}

func (s *ipsState) isDuplicate(k ipsDedupeKey, now time.Time) bool {
	s.dedupeMu.Lock()
	defer s.dedupeMu.Unlock()
	if last, ok := s.dedupe[k]; ok && now.Sub(last) < ipsDedupeWindow {
		return true
	}
	if len(s.dedupe) >= maxIPSDedupe {
		for dk, last := range s.dedupe {
			if now.Sub(last) >= ipsDedupeWindow {
				delete(s.dedupe, dk)
			}
		}
	}
	if _, ok := s.dedupe[k]; ok || len(s.dedupe) < maxIPSDedupe {
		s.dedupe[k] = now
	}
	return false
}

// listenIPS creates the Unix stream socket listener for Suricata EVE JSON (filetype: unix_stream).
func listenIPS(ctx context.Context, path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: socket directory shared with sidecar
		return nil, fmt.Errorf("ips socket dir: %w", err)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket != 0 {
			_ = os.Remove(path)
		}
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("ips eve listen %s: %w", path, err)
	}
	// Shared private volume (/run/opensase-ips) between Edge and Suricata sidecars, which may run
	// under different UIDs.
	_ = os.Chmod(path, 0o666) //nolint:gosec // G302: private container volume shared with Suricata sidecar
	return ln, nil
}

// serve accepts EVE stream connections from Suricata sidecars until ctx is cancelled.
func (s *ipsState) serve(ctx context.Context, ln net.Listener) {
	var (
		mu    sync.Mutex
		conns = map[net.Conn]struct{}{}
	)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		if s.socketPath != "" {
			if fi, err := os.Lstat(s.socketPath); err == nil && fi.Mode()&os.ModeSocket != 0 {
				_ = os.Remove(s.socketPath)
			}
		}
	}()

	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil && s.log != nil {
				s.log.Warn("ips eve accept stopped", "err", err)
			}
			return
		}
		mu.Lock()
		conns[c] = struct{}{}
		mu.Unlock()
		s.writers.Add(1)
		go func(conn net.Conn) {
			defer func() {
				_ = conn.Close()
				mu.Lock()
				delete(conns, conn)
				mu.Unlock()
				s.writers.Add(-1)
			}()
			if err := readEVELines(conn, ipsMaxLineBytes, s.handleLine); err != nil && ctx.Err() == nil && s.log != nil {
				s.log.Debug("ips eve connection closed", "err", err)
			}
		}(c)
	}
}

// readEVELines reads newline-delimited JSON objects up to maxLine bytes each. Oversize lines
// are drained and skipped without closing the connection.
func readEVELines(r io.Reader, maxLine int, handle func([]byte)) error {
	br := bufio.NewReaderSize(r, maxLine+2)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			continue
		}
		if len(line) > 0 {
			trimmed := bytes.TrimRight(line, "\r\n")
			if len(trimmed) > 0 && len(trimmed) <= maxLine {
				handle(trimmed)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

type eveEvent struct {
	Timestamp string    `json:"timestamp"`
	EventType string    `json:"event_type"`
	SrcIP     string    `json:"src_ip"`
	SrcPort   int       `json:"src_port"`
	DestIP    string    `json:"dest_ip"`
	DestPort  int       `json:"dest_port"`
	Proto     string    `json:"proto"`
	Alert     *eveAlert `json:"alert"`
}

type eveAlert struct {
	Action      string `json:"action"`
	SignatureID uint32 `json:"signature_id"`
	Signature   string `json:"signature"`
	Category    string `json:"category"`
	Severity    int    `json:"severity"`
}

// handleLine parses one EVE JSON line. Stats events update the health heartbeat; alert events
// matching a known tunnel device emit a FlowRecord (unless deduplicated within 60 s).
func (s *ipsState) handleLine(line []byte) {
	if len(line) == 0 || len(line) > ipsMaxLineBytes {
		return
	}
	var ev eveEvent
	if err := json.Unmarshal(line, &ev); err != nil {
		return
	}
	switch ev.EventType {
	case "stats":
		s.lastHeartbeat.Store(s.now().UnixNano())
	case "alert":
		s.handleAlert(ev)
	}
}

func (s *ipsState) handleAlert(ev eveEvent) {
	if ev.Alert == nil || s.reg == nil || s.flows == nil {
		return
	}
	srcIP, err := netip.ParseAddr(ev.SrcIP)
	if err != nil {
		return
	}
	destIP, err := netip.ParseAddr(ev.DestIP)
	if err != nil {
		return
	}
	srcIP = srcIP.Unmap()
	destIP = destIP.Unmap()

	var (
		d        *device
		peerIP   netip.Addr
		peerPort int
	)
	if dev := s.reg.byTunnelIP(srcIP); dev != nil {
		d = dev
		peerIP = destIP
		peerPort = ev.DestPort
	} else if dev := s.reg.byTunnelIP(destIP); dev != nil {
		d = dev
		peerIP = srcIP
		peerPort = ev.SrcPort
	} else {
		return
	}

	action := policy.ActionAllow
	if ev.Alert.Action == "blocked" {
		action = policy.ActionBlock
	}
	mode := ""
	if c := d.compiled.Load(); c != nil {
		switch c.IPSMode() {
		case policy.IPSPrevent, policy.IPSDetect:
			mode = c.IPSMode()
		}
	}
	if mode == "" {
		if action == policy.ActionBlock {
			mode = policy.IPSPrevent
		} else {
			mode = policy.IPSDetect
		}
	}
	if s.onAlert != nil {
		s.onAlert(mode)
	}

	now := s.now()
	if s.isDuplicate(ipsDedupeKey{deviceID: d.id, sid: ev.Alert.SignatureID, dst: peerIP}, now) {
		if s.onDeduped != nil {
			s.onDeduped(mode)
		}
		return
	}

	var dstPort uint16
	if peerPort > 0 && peerPort <= 65535 {
		dstPort = uint16(peerPort)
	}
	var domain string
	if s.snoop != nil {
		domain = s.snoop.lookup(d.id, peerIP)
	}
	rec := api.FlowRecord{
		Start:    parseEVETime(ev.Timestamp, now),
		Where:    "edge",
		DeviceID: d.id,
		Flow: policy.Flow{
			Protocol: strings.ToLower(ev.Proto),
			SrcIP:    srcIP.String(),
			DstIP:    destIP.String(),
			DstPort:  dstPort,
			Domain:   domain,
		},
		Decision: policy.Decision{
			Action: action,
			RuleID: "ips:" + strconv.FormatUint(uint64(ev.Alert.SignatureID), 10),
			Layer:  policy.LayerIPS,
			Log:    true,
		},
		Alert: &api.FlowAlert{
			SID:       ev.Alert.SignatureID,
			Signature: ev.Alert.Signature,
			Category:  ev.Alert.Category,
			Severity:  ev.Alert.Severity,
		},
	}
	s.flows.add(rec)
}

const suricataTimeLayout = "2006-01-02T15:04:05.999999999-0700"

func parseEVETime(raw string, fallback time.Time) time.Time {
	if raw == "" {
		return fallback
	}
	if t, err := time.Parse(suricataTimeLayout, raw); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC()
	}
	return fallback
}

// ipsDevices returns known devices with a tunnel address and an active IPS mode (detect or
// prevent) from their compiled policy snapshots.
func (e *Edge) ipsDevices() []ipsDevice {
	e.reg.mu.Lock()
	defer e.reg.mu.Unlock()
	out := make([]ipsDevice, 0, len(e.reg.devices))
	claimed := make(map[netip.Addr]struct{}, len(e.reg.devices))
	modeOf := func(d *device) string {
		if c := d.compiled.Load(); c != nil {
			return c.IPSMode()
		}
		return policy.IPSOff
	}
	for _, d := range e.reg.devices {
		if d.offset != 0 && d.ip4.IsValid() {
			claimed[d.ip4] = struct{}{}
			if m := modeOf(d); m == policy.IPSDetect || m == policy.IPSPrevent {
				out = append(out, ipsDevice{ip4: d.ip4, ip6: d.ip6, mode: m, routes: slices.Clone(d.routes)})
			}
		}
	}
	for _, d := range e.reg.devices {
		if d.offset == 0 && d.cpOffset != 0 {
			ip4, ip6 := addrAt(d.cpOffset)
			if _, used := claimed[ip4]; used {
				continue
			}
			claimed[ip4] = struct{}{}
			if m := modeOf(d); m == policy.IPSDetect || m == policy.IPSPrevent {
				out = append(out, ipsDevice{ip4: ip4, ip6: ip6, mode: m, routes: slices.Clone(d.routes)})
			}
		}
	}
	return out
}

// reconcileIPS applies OPENSASE-IPS mangle rules when IPS is enabled and the rule set changed.
func (e *Edge) reconcileIPS(ctx context.Context) {
	if e.ips == nil {
		return
	}
	run := e.natCmd
	if run == nil {
		run = runNAT
	}
	e.ips.reconcile(ctx, run, e.log, e.ipsDevices(), e.ipv6)
}

// startIPS starts the Suricata EVE Unix stream socket listener when IPS is enabled.
func (e *Edge) startIPS(ctx context.Context) {
	if e.ips == nil {
		return
	}
	ln, err := listenIPS(ctx, e.ips.socketPath)
	if err != nil {
		e.log.Warn("ips eve socket not listening; continuing without IPS alerts", "socket", e.ips.socketPath, "err", err)
		return
	}
	go e.ips.serve(ctx, ln)
	e.log.Info("ips eve listener ready", "socket", e.ips.socketPath, "queue", e.ips.queue, "detectQueue", e.ips.detectQueue, "failClosed", e.ips.failClosed)
}

// ipsUp reports whether the IPS EVE socket has a connected Suricata writer and recent stats.
func (e *Edge) ipsUp() bool {
	if e.ips == nil {
		return false
	}
	return e.ips.up(e.ips.now())
}

// ipsState returns "up" or "down" when IPS is enabled, or "" when disabled.
func (e *Edge) ipsState() string {
	if e.ips == nil {
		return ""
	}
	if e.ipsUp() {
		return "up"
	}
	return "down"
}
