//go:build linux

package clientnet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	wanTableBase    = 51830
	wanRulePriority = 5190
	maxWANUplinks   = 2
)

type wanIPRunner func(ctx context.Context, args ...string) error

func runWANIP(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput() //nolint:gosec // G204: fixed binary; args built from validated uplink config
	if err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func validateUplink(u Uplink) error {
	if u.Dev == "" {
		return errors.New("clientnet: uplink interface is required")
	}
	if u.GW.IsValid() && (!u.GW.Is4() || u.GW.Zone() != "") {
		return fmt.Errorf("clientnet: uplink %s gateway %s must be IPv4", u.Dev, u.GW)
	}
	return nil
}

func wanRouteArgs(op, dst string, u Uplink, table string) []string {
	args := []string{"route", op, dst}
	if u.GW.IsValid() {
		args = append(args, "via", u.GW.String())
	}
	args = append(args, "dev", u.Dev)
	if table != "" {
		args = append(args, "table", table)
	}
	return args
}

func wanSetupCommands(uplinks []Uplink) ([]ipCmd, error) {
	if len(uplinks) == 0 {
		return nil, errors.New("clientnet: at least one uplink is required")
	}
	if len(uplinks) > maxWANUplinks {
		return nil, fmt.Errorf("clientnet: at most %d uplinks supported", maxWANUplinks)
	}
	var cmds []ipCmd
	for i, u := range uplinks {
		if err := validateUplink(u); err != nil {
			return nil, err
		}
		table := fmt.Sprint(wanTableBase + i)
		mark := fmt.Sprintf("0x%x", WANMarkBase+uint32(i))
		prio := fmt.Sprint(wanRulePriority)

		cmds = append(cmds, ipCmd{
			args:     wanRouteArgs("replace", "default", u, table),
			undoArgs: wanRouteArgs("del", "default", u, table),
		})
		ruleDel := []string{"rule", "del", "fwmark", mark, "lookup", table, "priority", prio}
		ruleAdd := []string{"rule", "add", "fwmark", mark, "lookup", table, "priority", prio}
		// Delete any stale rule left by an unclean exit before adding.
		cmds = append(cmds,
			ipCmd{args: ruleDel, optional: true},
			ipCmd{args: ruleAdd, undoArgs: ruleDel},
		)
	}
	return cmds, nil
}

func wanSetupWith(ctx context.Context, uplinks []Uplink, run wanIPRunner) (func(), error) {
	cmds, err := wanSetupCommands(uplinks)
	if err != nil {
		return nil, err
	}
	var undoCmds [][]string
	rollback := func() { //nolint:contextcheck // runs at teardown, after the setup context may be done
		for i := len(undoCmds) - 1; i >= 0; i-- {
			_ = run(context.Background(), undoCmds[i]...)
		}
	}
	for _, c := range cmds {
		if err := run(ctx, c.args...); err != nil {
			if c.optional {
				continue
			}
			rollback()
			return nil, err
		}
		if len(c.undoArgs) > 0 {
			undoCmds = append(undoCmds, c.undoArgs)
		}
	}
	return rollback, nil
}

// WANSetup installs per-uplink routing tables (51830+i) and fwmark probe rules
// (0x51830+i at priority 5190) for multi-WAN health checks (ADR-0052).
// The returned undo removes the installed rules and routes.
func WANSetup(ctx context.Context, uplinks []Uplink) (undo func(), err error) {
	return wanSetupWith(ctx, uplinks, runWANIP)
}

func wanSwitchCommands(u Uplink, bypass []netip.Addr, useMeshTable bool) ([][]string, error) {
	if err := validateUplink(u); err != nil {
		return nil, err
	}
	var cmds [][]string
	seen := make(map[netip.Addr]bool, len(bypass))
	for _, raw := range bypass {
		a := raw.Unmap().WithZone("")
		if !a.IsValid() || !a.Is4() || seen[a] {
			continue
		}
		seen[a] = true
		cmds = append(cmds, wanRouteArgs("replace", a.String()+"/32", u, ""))
	}
	if useMeshTable {
		cmds = append(cmds, wanRouteArgs("replace", "default", u, fmt.Sprint(meshTable)))
	}
	return cmds, nil
}

func wanSwitchWith(ctx context.Context, u Uplink, bypass []netip.Addr, useMeshTable bool, run wanIPRunner) error {
	cmds, err := wanSwitchCommands(u, bypass, useMeshTable)
	if err != nil {
		return err
	}
	for _, args := range cmds {
		if err := run(ctx, args...); err != nil {
			return err
		}
	}
	return nil
}

// WANSwitch replaces every IPv4 bypass host route (/32) and, when useMeshTable is true,
// the IPv4 default route in the mesh table (51820) to send connector traffic via u (ADR-0052).
func WANSwitch(ctx context.Context, u Uplink, bypass []netip.Addr, useMeshTable bool) error {
	return wanSwitchWith(ctx, u, bypass, useMeshTable, runWANIP)
}

// WANDialControl returns a net.Dialer.Control callback that sets SO_MARK and
// SO_BINDTODEVICE so uplink probe sockets leave on the target interface (ADR-0052).
func WANDialControl(mark uint32, dev string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			if mark != 0 {
				if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark)); e != nil {
					sockErr = fmt.Errorf("SO_MARK 0x%x: %w", mark, e)
					return
				}
			}
			if dev != "" {
				if e := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, dev); e != nil {
					sockErr = fmt.Errorf("SO_BINDTODEVICE %s: %w", dev, e)
					return
				}
			}
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}
