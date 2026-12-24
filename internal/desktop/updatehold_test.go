package desktop

import (
	"context"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/selfupdate"
	"github.com/yuky2020/opensase/pkg/api"
)

type phaseUpdater string

func (p phaseUpdater) Run(context.Context, api.ClientUpdate) error { return nil }
func (p phaseUpdater) State() selfupdate.State                     { return selfupdate.State{Phase: string(p)} }

func TestShutdownHoldsKillSwitchDuringInstall(t *testing.T) {
	tests := []struct {
		name       string
		killSwitch bool
		connect    bool
		updater    Updater
		want       bool
	}{
		{"installing", true, true, phaseUpdater(selfupdate.PhaseInstalling), true},
		{"downloading", true, true, phaseUpdater(selfupdate.PhaseDownloading), false},
		{"no update", true, true, phaseUpdater(selfupdate.PhaseIdle), false},
		{"no updater", true, true, nil, false},
		{"kill switch off", false, true, phaseUpdater(selfupdate.PhaseInstalling), false},
		{"not connected", true, false, phaseUpdater(selfupdate.PhaseInstalling), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			nm := &fakeNetManager{}
			d := setupTestDaemon(t, &fakeEngine{enrolled: true, killSwitchOff: !tc.killSwitch}, nm)
			d.updater = tc.updater
			if tc.connect {
				if err := d.Connect(context.Background()); err != nil {
					t.Fatal(err)
				}
				if nm.released != 1 {
					t.Errorf("connect released the hold of the previous version %d times, want 1", nm.released)
				}
			}
			before := nm.released
			if err := d.Shutdown(); err != nil {
				t.Fatal(err)
			}
			if nm.released != before {
				t.Error("shutdown released the hold")
			}
			if got := len(nm.updateHolds) == 1; got != tc.want {
				t.Fatalf("held = %v, want %v", got, tc.want)
			}
			if tc.want && (nm.updateHolds[0] != 2*time.Minute || nm.holdUndos != 0) {
				t.Errorf("limit %v, settings undone before the hold: %d", nm.updateHolds[0], nm.holdUndos)
			}
			if tc.connect && nm.undoCalls != 1 {
				t.Errorf("undo calls = %d, want 1", nm.undoCalls)
			}
		})
	}
}

// A user who disconnects wants the network back, also right after a failed update.
func TestDisconnectReleasesUpdateHold(t *testing.T) {
	nm := &fakeNetManager{}
	d := setupTestDaemon(t, &fakeEngine{enrolled: true}, nm)
	if err := d.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if nm.released != 1 {
		t.Errorf("released %d times, want 1", nm.released)
	}
}
