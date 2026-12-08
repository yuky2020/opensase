package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/clientnet"
)

func TestParseWAN(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    []clientnet.Uplink
		wantErr bool
	}{
		{
			name: "two uplinks with gateways",
			in:   "eth0=192.0.2.1,wwan0=198.51.100.1",
			want: []clientnet.Uplink{
				{Dev: "eth0", GW: netip.MustParseAddr("192.0.2.1")},
				{Dev: "wwan0", GW: netip.MustParseAddr("198.51.100.1")},
			},
		},
		{
			name: "trims spaces and supports point-to-point uplink",
			in:   " eth0 = 192.0.2.1 , wwan0 ",
			want: []clientnet.Uplink{
				{Dev: "eth0", GW: netip.MustParseAddr("192.0.2.1")},
				{Dev: "wwan0"},
			},
		},
		{
			name: "single uplink with gateway",
			in:   "eth0.100=192.0.2.1",
			want: []clientnet.Uplink{
				{Dev: "eth0.100", GW: netip.MustParseAddr("192.0.2.1")},
			},
		},
		{
			name: "single point-to-point uplink",
			in:   "ppp0",
			want: []clientnet.Uplink{{Dev: "ppp0"}},
		},
		{name: "empty", in: "", wantErr: true},
		{name: "spaces and commas only", in: " , ", wantErr: true},
		{name: "more than two uplinks", in: "eth0=192.0.2.1,eth1=198.51.100.1,wwan0", wantErr: true},
		{name: "duplicate device with gateways", in: "eth0=192.0.2.1,eth0=198.51.100.1", wantErr: true},
		{name: "duplicate point-to-point device", in: "wwan0,wwan0", wantErr: true},
		{name: "empty device", in: "=192.0.2.1", wantErr: true},
		{name: "empty next hop after equals", in: "eth0=", wantErr: true},
		{name: "invalid next hop", in: "eth0=not-an-ip", wantErr: true},
		{name: "IPv6 next hop rejected", in: "eth0=2001:db8::1", wantErr: true},
		{name: "IPv4-mapped IPv6 next hop rejected", in: "eth0=::ffff:192.0.2.1", wantErr: true},
		{name: "unspecified next hop rejected", in: "eth0=0.0.0.0", wantErr: true},
		{name: "device starting with dash", in: "-eth0=192.0.2.1", wantErr: true},
		{name: "device with space", in: "eth 0=192.0.2.1", wantErr: true},
		{name: "device longer than 15 chars", in: "abcdefghijklmnop=192.0.2.1", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseWAN(tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("parseWAN(%q) err = %v, wantErr = %v", tc.in, err, tc.wantErr)
			}
			if tc.wantErr {
				if !strings.Contains(err.Error(), "-wan") {
					t.Errorf("error %q does not name -wan", err.Error())
				}
				return
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("parseWAN(%q) = %+v, want %+v", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseGatewayFlagsWAN(t *testing.T) {
	if !gatewaySupported() {
		t.Skip("gateway mode is Linux only")
	}
	tests := []struct {
		name    string
		o       options
		wantErr string
	}{
		{
			name: "valid wan with gateway",
			o:    options{gateway: "192.168.10.0/24", wan: "eth0=192.0.2.1,wwan0=198.51.100.1"},
		},
		{
			name:    "wan without gateway",
			o:       options{wan: "eth0=192.0.2.1,wwan0"},
			wantErr: "-wan requires -gateway",
		},
		{
			name:    "invalid wan value",
			o:       options{gateway: "192.168.10.0/24", wan: "eth0=2001:db8::1"},
			wantErr: "-wan",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := parseGatewayFlags(tc.o)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

type fakeClock struct {
	ch       chan time.Time
	stepDone chan struct{}
	mu       sync.Mutex
	interval time.Duration
	stopped  bool
}

func newFakeClock() *fakeClock {
	return &fakeClock{
		ch:       make(chan time.Time),
		stepDone: make(chan struct{}),
	}
}

func (c *fakeClock) NewTicker(d time.Duration) wanTicker {
	c.mu.Lock()
	c.interval = d
	c.mu.Unlock()
	return &fakeTicker{c: c}
}

func (c *fakeClock) tick(t *testing.T) {
	t.Helper()
	select {
	case c.ch <- time.Now():
	case <-time.After(5 * time.Second):
		t.Fatal("timed out sending fake tick")
	}
	select {
	case <-c.stepDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for wanMonitor step")
	}
}

type fakeTicker struct{ c *fakeClock }

func (f *fakeTicker) Chan() <-chan time.Time { return f.c.ch }
func (f *fakeTicker) Stop() {
	f.c.mu.Lock()
	f.c.stopped = true
	f.c.mu.Unlock()
}

type fakeProber struct {
	mu   sync.Mutex
	errs map[int]error
}

func newFakeProber() *fakeProber {
	return &fakeProber{errs: make(map[int]error)}
}

func (p *fakeProber) setErr(uplink int, err error) {
	p.mu.Lock()
	p.errs[uplink] = err
	p.mu.Unlock()
}

func (p *fakeProber) Probe(_ context.Context, uplink int) error {
	p.mu.Lock()
	err := p.errs[uplink]
	p.mu.Unlock()
	return err
}

type fakeSwitcher struct {
	mu    sync.Mutex
	calls []int
	err   error
}

func (s *fakeSwitcher) setErr(err error) {
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
}

func (s *fakeSwitcher) Switch(_ context.Context, uplink int) error {
	s.mu.Lock()
	s.calls = append(s.calls, uplink)
	err := s.err
	s.mu.Unlock()
	return err
}

func (s *fakeSwitcher) recorded() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

func startTestMonitor(t *testing.T, uplinks []clientnet.Uplink) (*wanMonitor, *fakeClock, *fakeProber, *fakeSwitcher) {
	t.Helper()
	clk := newFakeClock()
	pr := newFakeProber()
	sw := &fakeSwitcher{}
	mon := newWANMonitor(uplinks, pr, sw, clk, slog.New(slog.DiscardHandler))
	mon.onStep = func() { clk.stepDone <- struct{}{} }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		mon.run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		clk.mu.Lock()
		stopped := clk.stopped
		clk.mu.Unlock()
		if !stopped {
			t.Error("monitor did not stop ticker on context cancel")
		}
	})
	return mon, clk, pr, sw
}

func TestWANMonitorFailoverAndFailback(t *testing.T) {
	uplinks := []clientnet.Uplink{
		{Dev: "eth0", GW: netip.MustParseAddr("192.0.2.1")},
		{Dev: "wwan0", GW: netip.MustParseAddr("198.51.100.1")},
	}
	mon, clk, pr, sw := startTestMonitor(t, uplinks)

	// Starts with both up and primary active.
	st := mon.Status()
	if st.Active != "eth0" || len(st.Uplinks) != 2 || !st.Uplinks[0].Up || !st.Uplinks[1].Up {
		t.Fatalf("initial status = %+v", st)
	}

	// Primary fails 2 times: still up, no switch.
	pr.setErr(0, errors.New("timeout"))
	clk.tick(t)
	clk.tick(t)
	clk.mu.Lock()
	gotInterval := clk.interval
	clk.mu.Unlock()
	if gotInterval != 2*time.Second {
		t.Fatalf("ticker interval = %v, want 2s", gotInterval)
	}
	if calls := sw.recorded(); len(calls) != 0 {
		t.Fatalf("unexpected switch after 2 failures: %v", calls)
	}
	st = mon.Status()
	if st.Active != "eth0" || !st.Uplinks[0].Up {
		t.Fatalf("after 2 failures status = %+v", st)
	}

	// Primary fails 3rd time: marked down, switches to uplink 1.
	clk.tick(t)
	if calls := sw.recorded(); !slices.Equal(calls, []int{1}) {
		t.Fatalf("switches after 3 failures = %v, want [1]", calls)
	}
	st = mon.Status()
	if st.Active != "wwan0" || st.Uplinks[0].Up || !st.Uplinks[1].Up {
		t.Fatalf("after 3 failures status = %+v", st)
	}

	// Primary recovers 4 times: still down, no switch back.
	pr.setErr(0, nil)
	for range 4 {
		clk.tick(t)
	}
	if calls := sw.recorded(); !slices.Equal(calls, []int{1}) {
		t.Fatalf("unexpected switch back after 4 successes: %v", calls)
	}
	st = mon.Status()
	if st.Active != "wwan0" || st.Uplinks[0].Up {
		t.Fatalf("after 4 successes status = %+v", st)
	}

	// Primary recovers 5th time: marked up, switches back to uplink 0.
	clk.tick(t)
	if calls := sw.recorded(); !slices.Equal(calls, []int{1, 0}) {
		t.Fatalf("switches after 5 successes = %v, want [1 0]", calls)
	}
	st = mon.Status()
	if st.Active != "eth0" || !st.Uplinks[0].Up || !st.Uplinks[1].Up {
		t.Fatalf("after 5 successes status = %+v", st)
	}
}

func TestWANMonitorHysteresisResetsOnMixedResults(t *testing.T) {
	uplinks := []clientnet.Uplink{
		{Dev: "eth0", GW: netip.MustParseAddr("192.0.2.1")},
		{Dev: "wwan0"},
	}
	mon, clk, pr, sw := startTestMonitor(t, uplinks)

	// 2 failures, 1 success, 2 failures must not trigger failover.
	pr.setErr(0, errors.New("down"))
	clk.tick(t)
	clk.tick(t)
	pr.setErr(0, nil)
	clk.tick(t)
	pr.setErr(0, errors.New("down"))
	clk.tick(t)
	clk.tick(t)
	if len(sw.recorded()) != 0 || mon.Status().Active != "eth0" {
		t.Fatalf("switched before 3 consecutive failures: calls=%v status=%+v", sw.recorded(), mon.Status())
	}

	// 3rd consecutive failure switches to 1.
	clk.tick(t)
	if !slices.Equal(sw.recorded(), []int{1}) {
		t.Fatalf("switches = %v, want [1]", sw.recorded())
	}

	// 4 successes, 1 failure, 4 successes must not trigger fail-back.
	pr.setErr(0, nil)
	for range 4 {
		clk.tick(t)
	}
	pr.setErr(0, errors.New("blip"))
	clk.tick(t)
	pr.setErr(0, nil)
	for range 4 {
		clk.tick(t)
	}
	if !slices.Equal(sw.recorded(), []int{1}) || mon.Status().Active != "wwan0" {
		t.Fatalf("switched back before 5 consecutive successes: calls=%v status=%+v", sw.recorded(), mon.Status())
	}

	// 5th consecutive success switches back to 0.
	clk.tick(t)
	if !slices.Equal(sw.recorded(), []int{1, 0}) || mon.Status().Active != "eth0" {
		t.Fatalf("after 5 consecutive successes: calls=%v status=%+v", sw.recorded(), mon.Status())
	}
}

func TestWANMonitorBothDownKeepsCurrent(t *testing.T) {
	uplinks := []clientnet.Uplink{
		{Dev: "eth0", GW: netip.MustParseAddr("192.0.2.1")},
		{Dev: "wwan0", GW: netip.MustParseAddr("198.51.100.1")},
	}
	mon, clk, pr, sw := startTestMonitor(t, uplinks)

	// Both fail together: no switch, stays on eth0.
	pr.setErr(0, errors.New("down"))
	pr.setErr(1, errors.New("down"))
	for range 3 {
		clk.tick(t)
	}
	if calls := sw.recorded(); len(calls) != 0 {
		t.Fatalf("unexpected switch when both down: %v", calls)
	}
	st := mon.Status()
	if st.Active != "eth0" || st.Uplinks[0].Up || st.Uplinks[1].Up {
		t.Fatalf("both down status = %+v", st)
	}

	// Secondary comes up after 5 ticks -> switches to wwan0.
	pr.setErr(1, nil)
	for range 5 {
		clk.tick(t)
	}
	if calls := sw.recorded(); !slices.Equal(calls, []int{1}) || mon.Status().Active != "wwan0" {
		t.Fatalf("after secondary recovery: calls=%v status=%+v", sw.recorded(), mon.Status())
	}

	// Now secondary also goes down while primary is still down -> stays on wwan0.
	pr.setErr(1, errors.New("down"))
	for range 3 {
		clk.tick(t)
	}
	if calls := sw.recorded(); !slices.Equal(calls, []int{1}) {
		t.Fatalf("unexpected switch when secondary also went down: %v", calls)
	}
	st = mon.Status()
	if st.Active != "wwan0" || st.Uplinks[0].Up || st.Uplinks[1].Up {
		t.Fatalf("both down on secondary status = %+v", st)
	}
}

func TestWANMonitorSwitchErrorRetried(t *testing.T) {
	uplinks := []clientnet.Uplink{
		{Dev: "eth0", GW: netip.MustParseAddr("192.0.2.1")},
		{Dev: "wwan0", GW: netip.MustParseAddr("198.51.100.1")},
	}
	mon, clk, pr, sw := startTestMonitor(t, uplinks)

	pr.setErr(0, errors.New("down"))
	sw.setErr(errors.New("rtnetlink busy"))

	// 3rd failure attempts Switch(1), which fails; active stays eth0.
	for range 3 {
		clk.tick(t)
	}
	if calls := sw.recorded(); !slices.Equal(calls, []int{1}) {
		t.Fatalf("switches after first failure = %v, want [1]", calls)
	}
	if st := mon.Status(); st.Active != "eth0" || st.Uplinks[0].Up {
		t.Fatalf("status after failed switch = %+v", st)
	}

	// Next tick retries Switch(1) and succeeds.
	sw.setErr(nil)
	clk.tick(t)
	if calls := sw.recorded(); !slices.Equal(calls, []int{1, 1}) {
		t.Fatalf("switches after retry = %v, want [1 1]", calls)
	}
	if st := mon.Status(); st.Active != "wwan0" || st.Uplinks[0].Up || !st.Uplinks[1].Up {
		t.Fatalf("status after retry success = %+v", st)
	}
}

func TestStrictRPFilter(t *testing.T) {
	ups := []clientnet.Uplink{{Dev: "eth0"}, {Dev: "wwan0"}}
	tests := []struct {
		name string
		vals map[string]string
		want []string
	}{
		{"loose everywhere", map[string]string{"all": "2", "eth0": "2", "wwan0": "2"}, nil},
		{"strict on one device", map[string]string{"all": "0", "eth0": "0", "wwan0": "1"}, []string{"wwan0"}},
		{"strict all, loose device wins", map[string]string{"all": "1", "eth0": "2", "wwan0": "0"}, []string{"wwan0"}},
		{"unreadable", map[string]string{}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			read := func(p string) ([]byte, error) {
				name := strings.TrimSuffix(strings.TrimPrefix(p, "/proc/sys/net/ipv4/conf/"), "/rp_filter")
				v, ok := tc.vals[name]
				if !ok {
					return nil, os.ErrNotExist
				}
				return []byte(v + "\n"), nil
			}
			if got := strictRPFilter(ups, read); !slices.Equal(got, tc.want) {
				t.Errorf("strictRPFilter = %v, want %v", got, tc.want)
			}
		})
	}
}
