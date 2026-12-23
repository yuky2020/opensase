package desktop

import (
	"context"
	"errors"
	"time"

	"github.com/yuky2020/opensase/internal/clientnet"
)

const (
	// netSettle is how long the default routes must stay the same before the daemon follows
	// them: a new network brings its address, IPv4 route and IPv6 route one after the other.
	netSettle = time.Second
	// netRetry is the pause before the settings for a new network are tried again.
	netRetry = 10 * time.Second
)

// watchNetwork keeps the tunnel working when the machine moves to another network: Wi-Fi to
// cable, another access point, or waking up somewhere else.
func (d *Daemon) watchNetwork(ctx context.Context) {
	events := make(chan struct{}, 1)
	go func() {
		err := d.netMgr.WatchNetwork(ctx, func() {
			select {
			case events <- struct{}{}:
			default:
			}
		})
		if err != nil && ctx.Err() == nil {
			d.log.Error("network changes are not followed; reconnect after changing network", "err", err)
		}
	}()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-events:
			if d.networkMoved(ctx) {
				timer.Reset(d.netSettle)
			}
		case <-timer.C:
			if !d.followNetwork(ctx) {
				timer.Reset(d.netRetry)
			}
		}
	}
}

// networkMoved reports whether the routes of a connected tunnel lead through a network that is
// no longer the current one. Without any network there is nothing to follow yet, but the system
// has dropped the routes, so the next network counts as new even if it looks the same.
func (d *Daemon) networkMoved(ctx context.Context) bool {
	d.connMu.Lock()
	defer d.connMu.Unlock()
	if !d.connected {
		return false
	}
	gw := d.netMgr.Gateways(ctx, d.netCfg.Dev)
	if gw.None() {
		d.gateways = gw
		return false
	}
	return d.netBroken || gw != d.gateways
}

// followNetwork installs the network settings again for the current network and tells the
// engine. With the kill switch on, traffic outside the tunnel stays blocked throughout. It
// reports false when it must be tried again.
func (d *Daemon) followNetwork(ctx context.Context) bool {
	d.connMu.Lock()
	defer d.connMu.Unlock()
	if !d.connected {
		return true
	}
	gw := d.netMgr.Gateways(ctx, d.netCfg.Dev)
	if gw.None() || (!d.netBroken && gw == d.gateways) {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := d.reinstall(ctx); err != nil {
		d.log.Error("network changed, but its settings could not be installed; trying again", "err", err, "trafficBlocked", d.netCfg.KillSwitch)
		return false
	}
	d.gateways = gw
	d.log.Info("network changed: tunnel routes moved to it", "ipv4", gw.V4, "ipv6", gw.V6)
	d.eng.NetworkChanged(ctx)
	return true
}

// reinstall replaces the installed settings by the same ones for the current network. After a
// failure netBroken is set and undo, if any, removes the kill switch that still blocks.
func (d *Daemon) reinstall(ctx context.Context) error {
	if d.netBroken {
		undo, err := d.netMgr.Configure(ctx, d.dev, d.netCfg, d.log)
		if err != nil {
			return err
		}
		if d.undo != nil {
			d.undo() // the kill switch kept since the failure; the new one is in place
		}
		d.undo, d.netBroken = undo, false
		return nil
	}
	undo, err := clientnet.Reapply(ctx, d.netCfg, d.netCfg, d.undo,
		func(ctx context.Context, c clientnet.Config) (func(), error) {
			return d.netMgr.Configure(ctx, d.dev, c, d.log)
		},
		func(ctx context.Context, c clientnet.Config) (func(), error) {
			return d.netMgr.HoldKillSwitch(ctx, c, d.log)
		})
	d.undo = undo
	d.netBroken = err != nil && !errors.Is(err, clientnet.ErrKeptOld)
	return err
}
