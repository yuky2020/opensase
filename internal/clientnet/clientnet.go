// Package clientnet configures the desktop client's network (routes, DNS, TUN) on Linux
// and Windows (ADR-0032).
package clientnet

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"

	"golang.zx2c4.com/wireguard/tun"
)

// MeshMark is the firewall mark of the client's own direct-link sockets (ADR-0034).
// Marked packets bypass the tunnel's split routes via a dedicated Linux routing table
// and are permitted past the kill switch.
const MeshMark uint32 = 0x6f73

// localNetMetric is the metric of the routes to local networks outside the tunnel
// (ADR-0054): high, so an existing route of the same prefix (an on-link subnet) wins.
const localNetMetric = 4000

// Config holds network interface and routing parameters.
type Config struct {
	Dev    string
	IPv4   string
	IPv6   string
	MTU    int
	Bypass []string
	DNS    []string
	// KillSwitch blocks traffic outside the tunnel while it is up (issues #78, #79).
	KillSwitch bool
	// MeshMark, when non-zero, configures Linux policy routing and the kill switch
	// so sockets marked with SO_MARK=MeshMark leave via the physical interface (ADR-0034).
	MeshMark uint32
	// LocalNetworks are kept outside the tunnel (ADR-0054): routed through the physical
	// gateway with a high metric (link-local ones get no route; on-link subnets keep their own
	// routes) and permitted by the kill switch.
	LocalNetworks []netip.Prefix
	// LocalDomains are DNS suffixes resolved by the resolver of the physical network while
	// connected (ADR-0058); LocalMDNS permits mDNS on the physical interfaces. Both apply only
	// with LocalNetworks, which hold that resolver.
	LocalDomains []string
	LocalMDNS    bool
}

// NetworkSettingsChanged reports whether a new snapshot changed a setting that Configure must
// re-apply while connected: the kill switch, the local networks or the local names.
func NetworkSettingsChanged(old, next Config) bool {
	return old.KillSwitch != next.KillSwitch ||
		!slices.Equal(old.LocalNetworks, next.LocalNetworks) ||
		!slices.Equal(old.LocalDomains, next.LocalDomains) ||
		old.LocalMDNS != next.LocalMDNS
}

// Configure configures the TUN device, addresses, routes, and DNS.
// It returns an undo function that tears down installed routes and settings.
func Configure(ctx context.Context, dev tun.Device, c Config, log *slog.Logger) (undo func(), err error) {
	if log == nil {
		log = slog.Default()
	}
	return configurePlatform(ctx, dev, c, log)
}

// CreateTUN creates a TUN interface with the specified name and MTU.
// On Windows, it verifies that wintun.dll is present next to the executable.
func CreateTUN(name string, mtu int) (tun.Device, error) {
	return createTUNPlatform(name, mtu)
}

// DefaultTUNName returns the default TUN interface name for the current platform.
func DefaultTUNName() string {
	return defaultTUNNamePlatform()
}

// PrintRouteInstructions writes instructions to stderr on how to configure routes manually.
func PrintRouteInstructions(c Config) {
	printRouteInstructionsPlatform(c)
}

// CleanupKillSwitch removes a kill switch left by a daemon that did not stop cleanly
// (issue #79). It does nothing where no kill switch is installed.
func CleanupKillSwitch(ctx context.Context) error { return cleanupKillSwitchPlatform(ctx) }
