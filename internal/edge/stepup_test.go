package edge

import (
	"context"
	"testing"

	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

// A step-up rule (ADR-0048) blocks at the Edge without the cloud decision path.
func TestFilterStepUpBlocks(t *testing.T) {
	fx := newFixture(t)
	setDeviceGeoRules(t, fx, "d1", 1, false, []policy.Rule{
		{ID: "hr", Source: policy.SourceTenant, Priority: 1, Action: policy.ActionAllow, Match: policy.Match{CIDRs: []string{"198.51.100.0/24"}, AuthMaxAge: 3600}},
	})
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d := fx.e.reg.get("d1")
	fx.e.reg.mu.Lock()
	if err := fx.e.reg.allocateLocked(d); err != nil {
		fx.e.reg.mu.Unlock()
		t.Fatal(err)
	}
	me := d.ip4.String()
	fx.e.reg.mu.Unlock()

	ft := newFakeTUN()
	f := newFilter(ft, fx.e)
	defer f.Close()
	rd := startReader(f)
	syn := ipv4(me, "198.51.100.10", packet.ProtoTCP, tcpSeg(45000, 443, packet.FlagSYN))
	before := ft.nWrites()
	if _, err := f.Write([][]byte{syn}, 0); err != nil {
		t.Fatal(err)
	}
	if ft.nWrites() > before {
		t.Fatal("step-up flow passed without a recent sign-in")
	}
	if _, ok := readOne(t, rd); !ok {
		t.Fatal("expected RST for the step-up block")
	}
	fx.cp.mu.Lock()
	decides := fx.cp.decides
	fx.cp.mu.Unlock()
	if decides != 0 {
		t.Fatalf("step-up used the cloud decision path (%d calls)", decides)
	}
}
