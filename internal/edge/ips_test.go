package edge

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func addPeerWithIPS(t *testing.T, fx *fixture, tenant, deviceID string, offset uint32, mode string) {
	t.Helper()
	snap := &policy.Snapshot{
		SchemaVersion: 1,
		Version:       uint64(time.Now().UnixNano()), // the Edge ignores snapshots that are not newer
		TenantID:      tenant,
		UserID:        "u-" + tenant,
		DeviceID:      deviceID,
		IssuedAt:      time.Now(),
		ExpiresAt:     time.Now().Add(time.Hour),
		Firewall:      policy.FirewallPolicy{DefaultAction: policy.ActionAllow},
		IPS:           policy.IPSPolicy{Mode: mode},
	}
	env, err := policy.Sign(snap, fx.kid, fx.sk)
	if err != nil {
		t.Fatal(err)
	}
	fx.cp.mu.Lock()
	defer fx.cp.mu.Unlock()
	for i, existing := range fx.cp.peers.Devices {
		if existing.DeviceID == deviceID {
			fx.cp.peers.Devices[i].Snapshot = *env
			fx.cp.peers.Devices[i].TunnelOffset = offset
			return
		}
	}
	fx.cp.peers.Devices = append(fx.cp.peers.Devices, api.EdgeDevice{
		DeviceID:     deviceID,
		TenantID:     tenant,
		Snapshot:     *env,
		TunnelOffset: offset,
	})
}

func TestIPSRuleComputation(t *testing.T) {
	st := newIPSState(Config{IPSQueue: 0, IPSDetectQueue: 1, IPSEVESocket: "/run/opensase-ips/eve.sock"}, nil, nil, nil, nil)

	d2v4, d2v6 := addrAt(2)
	d3v4, d3v6 := addrAt(3)
	d4v4, d4v6 := addrAt(4)
	d5v4, d5v6 := addrAt(5)

	devices := []ipsDevice{
		{ip4: d5v4, ip6: d5v6, mode: policy.IPSPrevent},
		{ip4: d3v4, ip6: d3v6, mode: policy.IPSOff},
		{ip4: d4v4, ip6: d4v6, mode: ""},
		{ip4: d2v4, ip6: d2v6, mode: policy.IPSDetect},
	}

	r4, r6 := st.computeRules(devices, false)
	want4 := []ipsRule{
		{addr: host(d2v4), mode: policy.IPSDetect},
		{addr: host(d5v4), mode: policy.IPSPrevent},
	}
	if !reflect.DeepEqual(r4, want4) {
		t.Fatalf("rules4 (ipv6=false) = %+v, want %+v", r4, want4)
	}
	if len(r6) != 0 {
		t.Fatalf("rules6 (ipv6=false) = %+v, want empty", r6)
	}

	r4, r6 = st.computeRules(devices, true)
	want6 := []ipsRule{
		{addr: host(d2v6), mode: policy.IPSDetect},
		{addr: host(d5v6), mode: policy.IPSPrevent},
	}
	if !reflect.DeepEqual(r4, want4) {
		t.Fatalf("rules4 (ipv6=true) = %+v, want %+v", r4, want4)
	}
	if !reflect.DeepEqual(r6, want6) {
		t.Fatalf("rules6 (ipv6=true) = %+v, want %+v", r6, want6)
	}
}

func TestIPSReconcileOnlyOnChangeAndFailClosed(t *testing.T) {
	t.Run("fail_open_and_rebuild_on_change", func(t *testing.T) {
		sock := filepath.Join(t.TempDir(), "eve.sock")
		fx := newFixtureCfg(t, func(c *Config) {
			c.IPSQueue = 3
			c.IPSDetectQueue = 7
			c.IPSEVESocket = sock
		})
		fx.e.ipv6 = true

		var mu sync.Mutex
		var cmds []string
		jumpInstalled := map[string]bool{}
		fx.e.natCmd = func(_ context.Context, bin string, args ...string) error {
			mu.Lock()
			defer mu.Unlock()
			cmds = append(cmds, bin+" "+strings.Join(args, " "))
			if len(args) >= 6 && args[3] == "mangle" && args[4] == "-C" && args[5] == "FORWARD" {
				if !jumpInstalled[bin] {
					return errors.New("rule does not exist")
				}
			}
			if len(args) >= 6 && args[3] == "mangle" && args[4] == "-I" && args[5] == "FORWARD" {
				jumpInstalled[bin] = true
			}
			return nil
		}

		addPeerWithIPS(t, fx, "acme", "d-detect", 2, policy.IPSDetect)
		addPeerWithIPS(t, fx, "beta", "d-prevent", 3, policy.IPSPrevent)
		addPeerWithIPS(t, fx, "gamma", "d-off", 4, policy.IPSOff)

		if err := fx.e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}

		d2v4, d2v6 := addrAt(2)
		d3v4, d3v6 := addrAt(3)
		wantInit := []string{
			"iptables -w 5 -t mangle -N OPENSASE-IPS",
			"iptables -w 5 -t mangle -C FORWARD -j OPENSASE-IPS",
			"iptables -w 5 -t mangle -I FORWARD 1 -j OPENSASE-IPS",
			"iptables -w 5 -t mangle -F OPENSASE-IPS",
			"iptables -w 5 -t mangle -N OPENSASE-IPS-A",
			"iptables -w 5 -t mangle -F OPENSASE-IPS-A",
			"iptables -w 5 -t mangle -A OPENSASE-IPS-A -s " + d2v4.String() + "/32 -j NFQUEUE --queue-num 7 --queue-bypass",
			"iptables -w 5 -t mangle -A OPENSASE-IPS-A -d " + d2v4.String() + "/32 -j NFQUEUE --queue-num 7 --queue-bypass",
			"iptables -w 5 -t mangle -A OPENSASE-IPS-A -s " + d3v4.String() + "/32 -j NFQUEUE --queue-num 3 --queue-bypass",
			"iptables -w 5 -t mangle -A OPENSASE-IPS-A -d " + d3v4.String() + "/32 -j NFQUEUE --queue-num 3 --queue-bypass",
			"iptables -w 5 -t mangle -A OPENSASE-IPS -j OPENSASE-IPS-A",
			"ip6tables -w 5 -t mangle -N OPENSASE-IPS",
			"ip6tables -w 5 -t mangle -C FORWARD -j OPENSASE-IPS",
			"ip6tables -w 5 -t mangle -I FORWARD 1 -j OPENSASE-IPS",
			"ip6tables -w 5 -t mangle -F OPENSASE-IPS",
			"ip6tables -w 5 -t mangle -N OPENSASE-IPS-A",
			"ip6tables -w 5 -t mangle -F OPENSASE-IPS-A",
			"ip6tables -w 5 -t mangle -A OPENSASE-IPS-A -s " + d2v6.String() + "/128 -j NFQUEUE --queue-num 7 --queue-bypass",
			"ip6tables -w 5 -t mangle -A OPENSASE-IPS-A -d " + d2v6.String() + "/128 -j NFQUEUE --queue-num 7 --queue-bypass",
			"ip6tables -w 5 -t mangle -A OPENSASE-IPS-A -s " + d3v6.String() + "/128 -j NFQUEUE --queue-num 3 --queue-bypass",
			"ip6tables -w 5 -t mangle -A OPENSASE-IPS-A -d " + d3v6.String() + "/128 -j NFQUEUE --queue-num 3 --queue-bypass",
			"ip6tables -w 5 -t mangle -A OPENSASE-IPS -j OPENSASE-IPS-A",
		}
		if !slices.Equal(cmds, wantInit) {
			t.Fatalf("initial commands:\n%s\nwant:\n%s", strings.Join(cmds, "\n"), strings.Join(wantInit, "\n"))
		}

		// Second sync with unchanged snapshots must not run any iptables commands.
		cmds = nil
		if err := fx.e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(cmds) != 0 {
			t.Fatalf("unchanged sync ran commands:\n%s", strings.Join(cmds, "\n"))
		}

		// Switch d-detect to off: the spare chain is filled and switched to.
		addPeerWithIPS(t, fx, "acme", "d-detect", 2, policy.IPSOff)
		if err := fx.e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}
		wantUpdate := []string{
			"iptables -w 5 -t mangle -N OPENSASE-IPS-B",
			"iptables -w 5 -t mangle -F OPENSASE-IPS-B",
			"iptables -w 5 -t mangle -A OPENSASE-IPS-B -s " + d3v4.String() + "/32 -j NFQUEUE --queue-num 3 --queue-bypass",
			"iptables -w 5 -t mangle -A OPENSASE-IPS-B -d " + d3v4.String() + "/32 -j NFQUEUE --queue-num 3 --queue-bypass",
			"iptables -w 5 -t mangle -R OPENSASE-IPS 1 -j OPENSASE-IPS-B",
			"ip6tables -w 5 -t mangle -N OPENSASE-IPS-B",
			"ip6tables -w 5 -t mangle -F OPENSASE-IPS-B",
			"ip6tables -w 5 -t mangle -A OPENSASE-IPS-B -s " + d3v6.String() + "/128 -j NFQUEUE --queue-num 3 --queue-bypass",
			"ip6tables -w 5 -t mangle -A OPENSASE-IPS-B -d " + d3v6.String() + "/128 -j NFQUEUE --queue-num 3 --queue-bypass",
			"ip6tables -w 5 -t mangle -R OPENSASE-IPS 1 -j OPENSASE-IPS-B",
		}
		if !slices.Equal(cmds, wantUpdate) {
			t.Fatalf("update commands:\n%s\nwant:\n%s", strings.Join(cmds, "\n"), strings.Join(wantUpdate, "\n"))
		}

		// Turn the last tenant off: an empty chain takes over.
		cmds = nil
		addPeerWithIPS(t, fx, "beta", "d-prevent", 3, policy.IPSOff)
		if err := fx.e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}
		wantClear := []string{
			"iptables -w 5 -t mangle -N OPENSASE-IPS-A",
			"iptables -w 5 -t mangle -F OPENSASE-IPS-A",
			"iptables -w 5 -t mangle -R OPENSASE-IPS 1 -j OPENSASE-IPS-A",
			"ip6tables -w 5 -t mangle -N OPENSASE-IPS-A",
			"ip6tables -w 5 -t mangle -F OPENSASE-IPS-A",
			"ip6tables -w 5 -t mangle -R OPENSASE-IPS 1 -j OPENSASE-IPS-A",
		}
		if !slices.Equal(cmds, wantClear) {
			t.Fatalf("clear commands:\n%s\nwant:\n%s", strings.Join(cmds, "\n"), strings.Join(wantClear, "\n"))
		}
	})

	t.Run("fail_closed_omits_queue_bypass", func(t *testing.T) {
		st := newIPSState(Config{IPSQueue: 2, IPSDetectQueue: 1, IPSFailClosed: true, IPSEVESocket: "/tmp/eve.sock"}, nil, nil, nil, nil)
		var cmds []string
		run := func(_ context.Context, bin string, args ...string) error {
			cmds = append(cmds, bin+" "+strings.Join(args, " "))
			if len(args) >= 5 && args[4] == "-C" {
				return errors.New("missing")
			}
			return nil
		}
		d2v4, _ := addrAt(2)
		st.reconcile(context.Background(), run, nil, []ipsDevice{{ip4: d2v4, mode: policy.IPSPrevent}}, false)
		for _, c := range cmds {
			if strings.Contains(c, "--queue-bypass") {
				t.Errorf("fail-closed command unexpectedly includes --queue-bypass: %s", c)
			}
		}
		wantSrc := "iptables -w 5 -t mangle -A OPENSASE-IPS-A -s " + d2v4.String() + "/32 -j NFQUEUE --queue-num 2"
		wantDst := "iptables -w 5 -t mangle -A OPENSASE-IPS-A -d " + d2v4.String() + "/32 -j NFQUEUE --queue-num 2"
		if !slices.Contains(cmds, wantSrc) || !slices.Contains(cmds, wantDst) {
			t.Fatalf("missing fail-closed NFQUEUE rules:\n%s", strings.Join(cmds, "\n"))
		}
	})

	t.Run("disabled_when_socket_empty", func(t *testing.T) {
		fx := newFixture(t) // IPSEVESocket == ""
		var cmds []string
		fx.e.natCmd = func(_ context.Context, bin string, args ...string) error {
			cmds = append(cmds, bin+" "+strings.Join(args, " "))
			return nil
		}
		addPeerWithIPS(t, fx, "acme", "d-prevent", 2, policy.IPSPrevent)
		if err := fx.e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(cmds) != 0 {
			t.Fatalf("disabled IPS ran commands: %v", cmds)
		}
		if fx.e.ipsUp() {
			t.Fatal("disabled IPS reported up")
		}
	})
}

func TestIPSNetAdminFailureLoggedOnce(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	st := newIPSState(Config{IPSQueue: 0, IPSDetectQueue: 1, IPSEVESocket: "/tmp/eve.sock"}, nil, nil, nil, log)
	d2v4, _ := addrAt(2)
	devs := []ipsDevice{{ip4: d2v4, mode: policy.IPSPrevent}}

	fail := true
	run := func(_ context.Context, _ string, _ ...string) error {
		if fail {
			return errors.New("operation not permitted")
		}
		return nil
	}
	st.reconcile(context.Background(), run, log, devs, false)
	st.reconcile(context.Background(), run, log, devs, false)
	if n := strings.Count(buf.String(), "ips steering not configured"); n != 1 {
		t.Fatalf("warn count = %d, want 1:\n%s", n, buf.String())
	}

	// Recovery resets warned and installs the rules.
	fail = false
	st.reconcile(context.Background(), run, log, devs, false)
	if len(st.applied4) != 1 {
		t.Fatalf("applied4 = %+v, want 1 rule after recovery", st.applied4)
	}
}

func TestIPSEVEParsing(t *testing.T) {
	baseNow := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	d1v4, _ := addrAt(2)
	d2v4, _ := addrAt(3)

	setup := func(t *testing.T) (*ipsState, *flowLog) {
		t.Helper()
		fx := newFixture(t)
		addPeerWithIPS(t, fx, "acme", "dev-prevent", 2, policy.IPSPrevent)
		addPeerWithIPS(t, fx, "beta", "dev-detect", 3, policy.IPSDetect)
		if err := fx.e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}
		fx.e.reg.mu.Lock()
		if err := fx.e.reg.allocateLocked(fx.e.reg.devices["dev-prevent"]); err != nil {
			t.Fatal(err)
		}
		if err := fx.e.reg.allocateLocked(fx.e.reg.devices["dev-detect"]); err != nil {
			t.Fatal(err)
		}
		fx.e.reg.mu.Unlock()

		snoopNow := time.Now()
		fx.e.snoop.add("dev-prevent", netip.MustParseAddr("198.51.100.10"), "c2.bad.example", time.Hour, snoopNow)
		fx.e.snoop.add("dev-detect", netip.MustParseAddr("203.0.113.50"), "scanner.example", time.Hour, snoopNow)

		fl := &flowLog{}
		st := newIPSState(Config{IPSQueue: 0, IPSDetectQueue: 1, IPSEVESocket: "/tmp/eve.sock"}, fx.e.reg, fx.e.snoop, fl, nil)
		st.now = func() time.Time { return baseNow }
		return st, fl
	}

	oversize := `{"event_type":"alert","pad":"` + strings.Repeat("a", ipsMaxLineBytes+100) + `"}` + "\n"
	validBlocked := `{"timestamp":"2026-12-07T14:59:55.000000+0000","event_type":"alert","src_ip":"` + d1v4.String() + `","src_port":51234,"dest_ip":"198.51.100.10","dest_port":443,"proto":"TCP","alert":{"action":"blocked","signature_id":2024897,"signature":"ET MALWARE C2 Beacon","category":"A Network Trojan was detected","severity":1}}` + "\n"
	validAllowed := `{"timestamp":"2026-12-07T14:59:56Z","event_type":"alert","src_ip":"` + d2v4.String() + `","src_port":41000,"dest_ip":"198.51.100.20","dest_port":80,"proto":"UDP","alert":{"action":"allowed","signature_id":2010937,"signature":"ET POLICY Suspicious UDP","category":"Misc Activity","severity":3}}` + "\n"
	inboundAlert := `{"event_type":"alert","src_ip":"203.0.113.50","src_port":8443,"dest_ip":"` + d2v4.String() + `","dest_port":55555,"proto":"TCP","alert":{"action":"allowed","signature_id":2100498,"signature":"GPL ATTACK_RESPONSE","category":"Potentially Bad Traffic","severity":2}}` + "\n"

	tests := []struct {
		name      string
		input     string
		wantCount int
		check     func(t *testing.T, st *ipsState, recs []api.FlowRecord)
	}{
		{
			name:      "blocked outbound alert with snoop domain",
			input:     validBlocked,
			wantCount: 1,
			check: func(t *testing.T, _ *ipsState, recs []api.FlowRecord) {
				r := recs[0]
				if r.Where != "edge" || r.DeviceID != "dev-prevent" {
					t.Errorf("where=%q device=%q", r.Where, r.DeviceID)
				}
				if r.Flow.Protocol != "tcp" || r.Flow.SrcIP != d1v4.String() || r.Flow.DstIP != "198.51.100.10" || r.Flow.DstPort != 443 || r.Flow.Domain != "c2.bad.example" {
					t.Errorf("flow = %+v", r.Flow)
				}
				if r.Decision.Layer != policy.LayerIPS || r.Decision.RuleID != "ips:2024897" || r.Decision.Action != policy.ActionBlock || !r.Decision.Log {
					t.Errorf("decision = %+v", r.Decision)
				}
				if r.Alert == nil || r.Alert.SID != 2024897 || r.Alert.Signature != "ET MALWARE C2 Beacon" || r.Alert.Category != "A Network Trojan was detected" || r.Alert.Severity != 1 {
					t.Errorf("alert = %+v", r.Alert)
				}
				wantTS := time.Date(2026, 12, 7, 14, 59, 55, 0, time.UTC)
				if !r.Start.Equal(wantTS) {
					t.Errorf("start = %v, want %v", r.Start, wantTS)
				}
			},
		},
		{
			name:      "allowed outbound alert",
			input:     validAllowed,
			wantCount: 1,
			check: func(t *testing.T, _ *ipsState, recs []api.FlowRecord) {
				r := recs[0]
				if r.DeviceID != "dev-detect" || r.Decision.Action != policy.ActionAllow || r.Decision.RuleID != "ips:2010937" || !r.Decision.Log {
					t.Errorf("record = %+v", r)
				}
				if r.Flow.Protocol != "udp" || r.Flow.DstPort != 80 || r.Flow.Domain != "" {
					t.Errorf("flow = %+v", r.Flow)
				}
				if r.Alert == nil || r.Alert.Severity != 3 {
					t.Errorf("alert = %+v", r.Alert)
				}
			},
		},
		{
			name:      "inbound alert uses remote side port and snoop domain",
			input:     inboundAlert,
			wantCount: 1,
			check: func(t *testing.T, _ *ipsState, recs []api.FlowRecord) {
				r := recs[0]
				if r.DeviceID != "dev-detect" || r.Flow.SrcIP != "203.0.113.50" || r.Flow.DstIP != d2v4.String() || r.Flow.DstPort != 8443 || r.Flow.Domain != "scanner.example" {
					t.Errorf("inbound flow = %+v (device=%q)", r.Flow, r.DeviceID)
				}
				if !r.Start.Equal(baseNow) {
					t.Errorf("fallback start = %v, want %v", r.Start, baseNow)
				}
			},
		},
		{
			name:      "non-alert events ignored",
			input:     "{\"event_type\":\"dns\",\"src_ip\":\"" + d1v4.String() + "\",\"dest_ip\":\"1.1.1.1\"}\n{\"event_type\":\"flow\"}\n",
			wantCount: 0,
		},
		{
			name:      "stats updates heartbeat only",
			input:     "{\"event_type\":\"stats\",\"stats\":{\"uptime\":30}}\n",
			wantCount: 0,
			check: func(t *testing.T, st *ipsState, _ []api.FlowRecord) {
				if st.lastHeartbeat.Load() != baseNow.UnixNano() {
					t.Errorf("lastHeartbeat = %d, want %d", st.lastHeartbeat.Load(), baseNow.UnixNano())
				}
			},
		},
		{
			name:      "oversize line skipped and next line still parsed",
			input:     oversize + validBlocked,
			wantCount: 1,
		},
		{
			name:      "malformed json ignored",
			input:     "{not valid json\n{\"event_type\":\"alert\",\"src_ip\":\"not-an-ip\",\"dest_ip\":\"1.1.1.1\",\"alert\":{\"signature_id\":1}}\n",
			wantCount: 0,
		},
		{
			name:      "unknown addresses ignored",
			input:     `{"event_type":"alert","src_ip":"192.0.2.1","src_port":1234,"dest_ip":"198.51.100.1","dest_port":443,"proto":"TCP","alert":{"action":"blocked","signature_id":99,"signature":"unknown host","severity":1}}` + "\n",
			wantCount: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, fl := setup(t)
			if err := readEVELines(strings.NewReader(tc.input), ipsMaxLineBytes, st.handleLine); err != nil {
				t.Fatalf("readEVELines: %v", err)
			}
			if len(fl.recs) != tc.wantCount {
				t.Fatalf("emitted %d records, want %d: %+v", len(fl.recs), tc.wantCount, fl.recs)
			}
			if tc.check != nil {
				tc.check(t, st, fl.recs)
			}
		})
	}
}

func TestIPSDedupeWindow(t *testing.T) {
	fx := newFixture(t)
	addPeerWithIPS(t, fx, "acme", "d1", 2, policy.IPSPrevent)
	addPeerWithIPS(t, fx, "acme", "d2", 3, policy.IPSPrevent)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.e.reg.mu.Lock()
	_ = fx.e.reg.allocateLocked(fx.e.reg.devices["d1"])
	_ = fx.e.reg.allocateLocked(fx.e.reg.devices["d2"])
	fx.e.reg.mu.Unlock()

	d1v4, _ := addrAt(2)
	d2v4, _ := addrAt(3)

	curTime := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	fl := &flowLog{}
	st := newIPSState(Config{IPSEVESocket: "/tmp/eve.sock"}, fx.e.reg, fx.e.snoop, fl, nil)
	st.now = func() time.Time { return curTime }
	var totalAlerts, dedupedAlerts int
	st.onAlert = func(string) { totalAlerts++ }
	st.onDeduped = func(string) { dedupedAlerts++ }

	mkAlert := func(src, dst string, sid string) []byte {
		return []byte(`{"event_type":"alert","src_ip":"` + src + `","src_port":50000,"dest_ip":"` + dst + `","dest_port":443,"proto":"TCP","alert":{"action":"blocked","signature_id":` + sid + `,"signature":"ET TEST","severity":1}}`)
	}

	// t=0: first alert emitted.
	st.handleLine(mkAlert(d1v4.String(), "198.51.100.1", "100"))
	// t=30s: identical alert suppressed, counted in metrics.
	curTime = curTime.Add(30 * time.Second)
	st.handleLine(mkAlert(d1v4.String(), "198.51.100.1", "100"))
	// Different SID, different dst, different device: all emitted.
	st.handleLine(mkAlert(d1v4.String(), "198.51.100.1", "101"))
	st.handleLine(mkAlert(d1v4.String(), "198.51.100.2", "100"))
	st.handleLine(mkAlert(d2v4.String(), "198.51.100.1", "100"))

	if len(fl.recs) != 4 || totalAlerts != 5 || dedupedAlerts != 1 {
		t.Fatalf("at t+30s: emitted=%d total=%d deduped=%d, want 4/5/1", len(fl.recs), totalAlerts, dedupedAlerts)
	}

	// t=60s: window elapsed for the first key -> emitted again.
	curTime = curTime.Add(30 * time.Second)
	st.handleLine(mkAlert(d1v4.String(), "198.51.100.1", "100"))
	if len(fl.recs) != 5 || totalAlerts != 6 || dedupedAlerts != 1 {
		t.Fatalf("at t+60s: emitted=%d total=%d deduped=%d, want 5/6/1", len(fl.recs), totalAlerts, dedupedAlerts)
	}

	// Sweep removes expired entries.
	st.sweep(curTime.Add(61 * time.Second))
	st.dedupeMu.Lock()
	remaining := len(st.dedupe)
	st.dedupeMu.Unlock()
	if remaining != 0 {
		t.Fatalf("dedupe map has %d entries after sweep, want 0", remaining)
	}
}

func TestIPSSocketAndHealthMetrics(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "eve.sock")
	fx := newFixtureCfg(t, func(c *Config) {
		c.IPSEVESocket = sock
		c.IPSDetectQueue = 1
	})
	fx.e.natCmd = func(context.Context, string, ...string) error { return nil }
	addPeerWithIPS(t, fx, "acme", "d-prev", 2, policy.IPSPrevent)
	addPeerWithIPS(t, fx, "beta", "d-det", 3, policy.IPSDetect)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.e.reg.mu.Lock()
	_ = fx.e.reg.allocateLocked(fx.e.reg.devices["d-prev"])
	_ = fx.e.reg.allocateLocked(fx.e.reg.devices["d-det"])
	fx.e.reg.mu.Unlock()

	base := time.Date(2026, 12, 7, 16, 0, 0, 0, time.UTC)
	var offset atomic.Int64
	fx.e.ips.now = func() time.Time { return base.Add(time.Duration(offset.Load())) }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenIPS(ctx, sock)
	if err != nil {
		t.Fatalf("listenIPS: %v", err)
	}
	go fx.e.ips.serve(ctx, ln)

	scrape := func() string {
		rec := httptest.NewRecorder()
		fx.e.opsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rec.Body.String()
	}
	waitFor := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s; metrics:\n%s", desc, scrape())
	}

	// Before any writer connects: ips_up == 0.
	if m := scrape(); !strings.Contains(m, "opensase_edge_ips_up 0\n") {
		t.Fatalf("expected ips_up 0 before connect:\n%s", m)
	}

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial eve socket: %v", err)
	}
	defer conn.Close()

	waitFor("writer connected", func() bool { return fx.e.ips.writers.Load() == 1 })
	// Connected writer without stats heartbeat yet: still 0.
	if m := scrape(); !strings.Contains(m, "opensase_edge_ips_up 0\n") {
		t.Fatalf("expected ips_up 0 before stats:\n%s", m)
	}

	d1v4, _ := addrAt(2)
	d2v4, _ := addrAt(3)
	payload := strings.Join([]string{
		`{"event_type":"stats","stats":{"uptime":30}}`,
		`{"event_type":"alert","src_ip":"` + d1v4.String() + `","src_port":50001,"dest_ip":"198.51.100.1","dest_port":443,"proto":"TCP","alert":{"action":"blocked","signature_id":2001,"signature":"ET Block","severity":1}}`,
		`{"event_type":"alert","src_ip":"` + d1v4.String() + `","src_port":50002,"dest_ip":"198.51.100.1","dest_port":443,"proto":"TCP","alert":{"action":"blocked","signature_id":2001,"signature":"ET Block","severity":1}}`,
		`{"event_type":"alert","src_ip":"` + d2v4.String() + `","src_port":50003,"dest_ip":"198.51.100.2","dest_port":80,"proto":"TCP","alert":{"action":"allowed","signature_id":2002,"signature":"ET Detect","severity":2}}`,
	}, "\n") + "\n"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write eve payload: %v", err)
	}

	waitFor("ips_up 1 and alerts counted", func() bool {
		m := scrape()
		return strings.Contains(m, "opensase_edge_ips_up 1\n") &&
			strings.Contains(m, `opensase_edge_ips_alerts_total{mode="prevent"} 2`+"\n") &&
			strings.Contains(m, `opensase_edge_ips_alerts_total{mode="detect"} 1`+"\n") &&
			strings.Contains(m, `opensase_edge_ips_alerts_deduped_total{mode="prevent"} 1`+"\n") &&
			strings.Contains(m, `opensase_edge_blocks_total{layer="ips"} 1`+"\n")
	})

	// Stale heartbeat (> 60 s): ips_up drops back to 0.
	offset.Store(int64(61 * time.Second))
	if m := scrape(); !strings.Contains(m, "opensase_edge_ips_up 0\n") {
		t.Fatalf("expected ips_up 0 after 61 s without stats:\n%s", m)
	}

	// Fresh stats restores ips_up to 1.
	if _, err := conn.Write([]byte("{\"event_type\":\"stats\"}\n")); err != nil {
		t.Fatalf("write fresh stats: %v", err)
	}
	waitFor("ips_up restored to 1", func() bool {
		return strings.Contains(scrape(), "opensase_edge_ips_up 1\n")
	})

	// Closing the writer drops ips_up to 0 immediately.
	_ = conn.Close()
	waitFor("ips_up 0 after disconnect", func() bool {
		return strings.Contains(scrape(), "opensase_edge_ips_up 0\n")
	})
}

func TestIPSState(t *testing.T) {
	// Disabled when IPSEVESocket is empty.
	disabled := newFixture(t)
	if got := disabled.e.ipsState(); got != "" {
		t.Fatalf("disabled ipsState() = %q, want empty", got)
	}

	// Enabled without a connected writer or recent heartbeat: "down".
	fx := newFixtureCfg(t, func(c *Config) {
		c.IPSEVESocket = filepath.Join(t.TempDir(), "eve.sock")
	})
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	fx.e.ips.now = func() time.Time { return now }
	if got := fx.e.ipsState(); got != "down" {
		t.Fatalf("enabled without writer ipsState() = %q, want down", got)
	}

	// Writer connected and recent stats heartbeat: "up".
	fx.e.ips.writers.Store(1)
	fx.e.ips.lastHeartbeat.Store(now.UnixNano())
	if got := fx.e.ipsState(); got != "up" {
		t.Fatalf("healthy ipsState() = %q, want up", got)
	}

	// Stale heartbeat drops back to "down".
	now = now.Add(ipsHeartbeatWindow + time.Second)
	if got := fx.e.ipsState(); got != "down" {
		t.Fatalf("stale heartbeat ipsState() = %q, want down", got)
	}
}
