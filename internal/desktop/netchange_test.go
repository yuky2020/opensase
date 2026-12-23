package desktop

import (
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yuky2020/opensase/internal/clientnet"
)

var (
	office = clientnet.Gateways{V4: "192.168.1.1 eth0 192.168.1.20/24"}
	home   = clientnet.Gateways{V4: "192.168.178.1 wlan0 192.168.178.30/24", V6: "fe80::1 wlan0"}
)

// netTest runs f with a connected daemon that follows the network, in fake time.
func netTest(t *testing.T, f func(t *testing.T, d *Daemon, eng *fakeEngine, nm *fakeNetManager, move func(clientnet.Gateways))) {
	synctest.Test(t, func(t *testing.T) {
		eng := &fakeEngine{enrolled: true}
		nm := &fakeNetManager{gateways: office}
		d := setupTestDaemon(t, eng, nm)
		if err := d.Connect(t.Context()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go d.watchNetwork(ctx)
		synctest.Wait()
		f(t, d, eng, nm, func(gw clientnet.Gateways) {
			nm.mu.Lock()
			nm.gateways = gw
			changed := nm.changed
			nm.mu.Unlock()
			changed()
			synctest.Wait()
		})
	})
}

func TestNetworkChange(t *testing.T) {
	type step struct {
		gw   clientnet.Gateways
		wait time.Duration
	}
	for _, tc := range []struct {
		name  string
		steps []step
		want  int // times the settings are installed again
	}{
		{"unrelated route change", []step{{office, time.Minute}}, 0},
		{"other network", []step{{home, time.Minute}}, 1},
		{"network gone", []step{{clientnet.Gateways{}, time.Minute}}, 0},
		{"back on a network that looks the same", []step{{clientnet.Gateways{}, time.Minute}, {office, time.Minute}}, 1},
		{"address, IPv4 and IPv6 arrive one by one", []step{{clientnet.Gateways{}, 100 * time.Millisecond}, {clientnet.Gateways{V4: home.V4}, 300 * time.Millisecond}, {home, time.Minute}}, 1},
		{"there and back before it settles", []step{{home, 100 * time.Millisecond}, {office, time.Minute}}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			netTest(t, func(t *testing.T, d *Daemon, eng *fakeEngine, nm *fakeNetManager, move func(clientnet.Gateways)) {
				for _, s := range tc.steps {
					move(s.gw)
					time.Sleep(s.wait)
				}
				synctest.Wait()
				if got := nm.configCalls - 1; got != tc.want || eng.netChanges != tc.want {
					t.Errorf("installed %d times, engine told %d times, want %d", got, eng.netChanges, tc.want)
				}
				if nm.undoCalls != tc.want || nm.holds != 0 || nm.holdCalls != tc.want {
					t.Errorf("undo %d, kill switch copies left %d of %d", nm.undoCalls, nm.holds, nm.holdCalls)
				}
				if !d.IsConnected() || eng.stopCalls != 0 {
					t.Error("the tunnel must stay up")
				}
				// Names could not be resolved at that moment.
				if want := []string{"192.0.2.1", "192.0.2.2"}; !slices.Equal(nm.lastCfg.Bypass, want) {
					t.Errorf("bypass = %v, want %v", nm.lastCfg.Bypass, want)
				}
			})
		})
	}
}

// When nothing can be installed the tunnel stays up, the kill switch keeps blocking, and the
// daemon tries again without another event.
func TestNetworkChangeRetries(t *testing.T) {
	netTest(t, func(t *testing.T, d *Daemon, eng *fakeEngine, nm *fakeNetManager, move func(clientnet.Gateways)) {
		nm.mu.Lock()
		nm.failConfigs = 3 // both attempts of Reapply and the first retry
		nm.mu.Unlock()
		move(home)
		time.Sleep(netSettle + netRetry + time.Second)
		synctest.Wait()
		if nm.holds != 1 || !d.IsConnected() || eng.netChanges != 0 {
			t.Fatalf("while broken: %d kill switch copies, connected %v, engine told %d times", nm.holds, d.IsConnected(), eng.netChanges)
		}
		d.reapplyNetwork() // a snapshot in between must not disturb it
		time.Sleep(netRetry)
		synctest.Wait()
		if nm.holds != 0 || eng.netChanges != 1 || eng.stopCalls != 0 {
			t.Fatalf("after the retry: %d kill switch copies, engine told %d times, stopped %d times", nm.holds, eng.netChanges, eng.stopCalls)
		}
		if err := d.Disconnect(); err != nil {
			t.Fatal(err)
		}
		if nm.undoCalls != 2 {
			t.Errorf("undo calls = %d, want 2", nm.undoCalls)
		}
		move(office)
		time.Sleep(time.Minute)
		if eng.netChanges != 1 {
			t.Error("a disconnected daemon must not follow the network")
		}
	})
}

// Disconnecting while the settings are missing removes the kill switch that still blocks.
func TestDisconnectWhileNetworkBroken(t *testing.T) {
	netTest(t, func(t *testing.T, d *Daemon, _ *fakeEngine, nm *fakeNetManager, move func(clientnet.Gateways)) {
		nm.mu.Lock()
		nm.failConfigs = 2
		nm.mu.Unlock()
		move(home)
		time.Sleep(2 * netSettle)
		synctest.Wait()
		if nm.holds != 1 {
			t.Fatalf("kill switch copies = %d, want 1", nm.holds)
		}
		if err := d.Disconnect(); err != nil || nm.holds != 0 {
			t.Fatalf("disconnect: %v, kill switch copies left %d", err, nm.holds)
		}
	})
}
