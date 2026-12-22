package edge

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func askIntranet() []policy.Rule {
	return []policy.Rule{{ID: "ask-app", Source: policy.SourceTenant, Priority: 5, Action: policy.ActionAsk,
		Match: policy.Match{Domains: []string{"intranet.acme.internal"}}}}
}

// TestBrokerAskRule: an "ask" rule on a private app waits for the Control Plane's verdict.
// Before, it was treated as an allow.
func TestBrokerAskRule(t *testing.T) {
	z := newZTNAFixture(t)
	z.rules = askIntranet()
	z.setPeer("d1", 2)
	if err := z.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	z.startConnector("acme", "c1")
	waitFor(t, func() bool { return len(z.e.hub.liveIDs()) == 1 })
	verdict := func(a policy.Action, rule string, err error) {
		z.cp.mu.Lock()
		z.cp.decide = func(_ string, f policy.Flow) (api.DecideResponse, error) {
			if f.Domain != "intranet.acme.internal" || f.Protocol != "tcp" || f.DstPort != z.backend {
				t.Errorf("asked about %+v", f)
			}
			return api.DecideResponse{Decision: policy.Decision{Action: a, RuleID: rule, Layer: policy.LayerCloud, Log: true}, TTL: 60}, err
		}
		z.cp.mu.Unlock()
		z.e.dec.mu.Lock()
		clear(z.e.dec.cache)
		z.e.dec.mu.Unlock()
	}

	verdict(policy.ActionAllow, "cloud-ok", nil)
	if got, err := roundTrip(t, z.dial(z.backend), "hi"); err != nil || got != "hi" {
		t.Fatalf("allowed: %q %v", got, err)
	}
	verdict(policy.ActionBlock, "cloud-no", nil)
	if got, _ := roundTrip(t, z.dial(z.backend), "hi"); got != "" {
		t.Fatalf("blocked, but got %q", got)
	}
	z.waitRecord2("cloud-no")
	verdict("", "", errors.New("control plane down"))
	if got, _ := roundTrip(t, z.dial(z.backend), "hi"); got != "" {
		t.Fatalf("no verdict, but got %q", got)
	}
	z.waitRecord2("decide:unavailable")
}

// waitRecord2 waits for a block recorded with rule, whatever its layer.
func (z *ztnaFixture) waitRecord2(rule string) {
	z.t.Helper()
	waitFor(z.t, func() bool {
		z.e.flows.mu.Lock()
		defer z.e.flows.mu.Unlock()
		for _, r := range z.e.flows.recs {
			if r.Decision.RuleID == rule && r.Decision.Action == policy.ActionBlock {
				return true
			}
		}
		return false
	})
}

// TestDeciderWaitTimeout: a Control Plane that does not answer blocks after the timeout.
func TestDeciderWaitTimeout(t *testing.T) {
	fx := newFixture(t)
	hold := make(chan struct{})
	defer close(hold)
	fx.cp.decide = func(string, policy.Flow) (api.DecideResponse, error) {
		<-hold
		return api.DecideResponse{}, errors.New("late")
	}
	start := time.Now()
	dec := fx.e.dec.wait(context.Background(), "d1", policy.Flow{Protocol: "tcp", DstIP: "192.0.2.1", DstPort: 1}, 50*time.Millisecond)
	if dec.Action != policy.ActionBlock || dec.RuleID != "decide:unavailable" || time.Since(start) > 5*time.Second {
		t.Fatalf("%+v after %v", dec, time.Since(start))
	}
}

// TestUDPBrokerAskRule: datagrams are dropped until the verdict is there.
func TestUDPBrokerAskRule(t *testing.T) {
	fx := newFixtureCfg(t, func(c *Config) { c.ZTNAUDPListen = DefaultZTNAUDPListen })
	fx.apps = []policy.PrivateApp{{ID: "intranet", Domains: []string{"intranet.acme.internal"}, UDPPorts: []policy.PortRange{{From: 7}}, ConnectorGroup: "default"}}
	fx.rules = askIntranet()
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d := fx.e.reg.get("d1")
	fx.e.reg.mu.Lock()
	_ = fx.e.reg.allocateLocked(d)
	fx.e.reg.mu.Unlock()
	var picked atomic.Int64
	fx.e.udp.pick = func(string, string) []udpConnector { picked.Add(1); return nil }
	var allow atomic.Bool
	fx.cp.decide = func(string, policy.Flow) (api.DecideResponse, error) {
		a := policy.ActionBlock
		if allow.Load() {
			a = policy.ActionAllow
		}
		return api.DecideResponse{Decision: policy.Decision{Action: a, RuleID: "cloud", Layer: policy.LayerCloud}, TTL: 60}, nil
	}
	ip, _ := fx.e.synth.assign("acme", "intranet.acme.internal", time.Now())
	send := func(port uint16) {
		fx.e.udp.handleDatagram(context.Background(), netip.AddrPortFrom(d.ip4, port), netip.AddrPortFrom(ip, 7), []byte("x"))
	}
	decided := func() bool {
		fx.e.dec.mu.Lock()
		defer fx.e.dec.mu.Unlock()
		return len(fx.e.dec.cache) == 1
	}
	send(4000)
	waitFor(t, decided)
	send(4000)
	if picked.Load() != 0 {
		t.Fatal("a blocked or undecided datagram reached a connector")
	}
	allow.Store(true)
	fx.e.dec.mu.Lock()
	clear(fx.e.dec.cache)
	fx.e.dec.mu.Unlock()
	send(4001)
	waitFor(t, decided)
	if picked.Load() != 0 {
		t.Fatal("an undecided datagram reached a connector")
	}
	send(4001)
	if picked.Load() != 1 {
		t.Fatal("an allowed datagram did not reach the connector")
	}
}

// scriptedConn answers Read with errs in order, then with the last one forever.
type scriptedConn struct {
	net.Conn
	errs  []error
	reads atomic.Int64
}

func (c *scriptedConn) Read([]byte) (int, error) {
	n := int(c.reads.Add(1))
	return 0, c.errs[min(n, len(c.errs))-1]
}

// TestRelayUDPReadErrors: the relay outlives a refused datagram and ends on any other error.
// Before, it spun on io.EOF, which the user-space stack of a site exit returns when closed.
func TestRelayUDPReadErrors(t *testing.T) {
	refused := &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("read", syscall.ECONNREFUSED)}
	refusedUser := &net.OpError{Op: "read", Net: "udp", Err: errors.New("connection was refused")}
	inner, peer := net.Pipe()
	defer peer.Close()
	c := &scriptedConn{Conn: inner, errs: []error{refused, refusedUser, io.EOF}}
	pr, pw := io.Pipe()
	defer pw.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://connector/v1/forward-udp", pr)
	if err != nil {
		t.Fatal(err)
	}
	resp := relayUDP(req, c)
	defer resp.Body.Close()
	done := make(chan error, 1)
	go func() { _, err := io.ReadAll(resp.Body); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the relay did not end")
	}
	if n := c.reads.Load(); n != 3 {
		t.Fatalf("%d reads, want 3", n)
	}
}
