// Command opensase-client is a headless Linux Client. It runs the same Go core as
// the Android app (mobile.Engine) on a Linux TUN, with a stub platform (no UID lookup, so
// app rules never match). It is meant for end-to-end tests in a container with NET_ADMIN:
//
//	OPENSASE_PROVISIONING_KEY=PK opensase-client -state /var/lib/opensase -control https://cp:8443 -enroll -routes
//
// The provisioning key is read from -key-file, else from $OPENSASE_PROVISIONING_KEY, else
// from -key (deprecated: visible in ps and docker inspect).
//
// Without -routes it only prints the ip commands needed to route traffic into the tunnel.
//
// A Branch Connector joins a site at enrolment with -site NAME (ADR-0041). With -site-claim
// it records the site in the state directory, and keepalived's notify_master script runs
//
//	opensase-client site-active -state /var/lib/opensase-client
//
// to claim the site's routes for this connector when it becomes the VRRP master.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/yuky2020/opensase/internal/clientnet"
	"github.com/yuky2020/opensase/internal/posture"
	"github.com/yuky2020/opensase/mobile"
	"github.com/yuky2020/opensase/pkg/api"
)

// envProvisioningKey holds the provisioning key; it is removed from the environment after
// reading so child processes (ip) do not inherit it.
const envProvisioningKey = "OPENSASE_PROVISIONING_KEY"

type options struct {
	state, control, key, keyFile, name, ca, network, tunName string
	gateway, gatewayMap                                      string
	geneveListen, geneveCIDRs, healthListen                  string
	site, wan                                                string
	transport                                                string
	enroll, routes, verbose, renewNow                        bool
	gatewayRouted                                            bool
	killSwitch                                               bool
	siteClaim                                                bool
	statusEvery                                              time.Duration
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == siteActiveCmd {
		log := slog.New(slog.NewTextHandler(os.Stderr, nil))
		if err := runSiteActive(os.Args[2:], os.Stdout, log); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				os.Exit(2)
			}
			log.Error("opensase-client site-active failed", "err", err)
			os.Exit(1)
		}
		return
	}
	var o options
	flag.StringVar(&o.state, "state", defaultStateDir, "state directory (keys, certificate, cached snapshot)")
	flag.StringVar(&o.control, "control", "", "Control Plane URL, e.g. https://cp:8443 (optionally #sha256=<CA fingerprint>)")
	flag.StringVar(&o.key, "key", "", "provisioning key (deprecated: visible in ps; use -key-file or $"+envProvisioningKey+")")
	flag.StringVar(&o.keyFile, "key-file", "", "file containing the provisioning key (used with -enroll)")
	flag.BoolVar(&o.renewNow, "renew-now", false, "renew the device certificate right after the tunnel is up (tests)")
	flag.BoolVar(&o.enroll, "enroll", false, "enroll if the state directory has no identity yet")
	flag.StringVar(&o.name, "name", hostname(), "device name sent at enrollment")
	flag.StringVar(&o.ca, "ca", "", "PEM file trusted for the enrollment request (copied to <state>/bootstrap-ca.pem)")
	flag.StringVar(&o.network, "network", "ethernet", "network type: wifi, cellular, roaming, ethernet, unknown")
	flag.StringVar(&o.transport, "transport", "", "tunnel transport (ADR-0056): auto (UDP, TCP 443 when UDP is blocked) or tcp (always TCP 443); empty keeps the saved choice")
	flag.StringVar(&o.tunName, "tun", clientnet.DefaultTUNName(), "TUN interface name")
	flag.BoolVar(&o.routes, "routes", false, "configure the TUN address and default routes with ip(8) (needs NET_ADMIN)")
	flag.BoolVar(&o.killSwitch, "kill-switch", true, "enable the OS kill switch when permitted by tenant policy (set -kill-switch=false in container environments without nftables)")
	flag.StringVar(&o.gateway, "gateway", "", "Workload Gateway mode (ADR-0015): comma-separated IPv4 subnets whose traffic is forwarded into the tunnel (implies -routes; needs iptables and the net.ipv4.ip_forward sysctl)")
	flag.BoolVar(&o.gatewayRouted, "gateway-routed", false, "routed mode (per-workload identity): do not masquerade gateway subnets; requires -gateway")
	flag.StringVar(&o.gatewayMap, "gateway-map", "", "routed address mapping (ADR-0051): comma-separated LAN=MAPPED CIDRs, e.g. 192.168.1.0/24=10.201.1.0/24 (requires -gateway-routed)")
	flag.StringVar(&o.geneveListen, "geneve-listen", "", "GENEVE ingress listen address, e.g. :6081 (requires -gateway)")
	flag.StringVar(&o.geneveCIDRs, "geneve-cidrs", "", "GENEVE ingress subnets, comma-separated IPv4 prefixes (requires -geneve-listen; must be within -gateway)")
	flag.StringVar(&o.healthListen, "health-listen", "", "HTTP health check listen address, e.g. :8080 (requires -gateway)")
	flag.StringVar(&o.site, "site", "", "Branch Connector site (ID or name) joined at enrolment (ADR-0041; requires -gateway)")
	flag.BoolVar(&o.siteClaim, "site-claim", false, "record -site so that 'opensase-client "+siteActiveCmd+"' (keepalived notify_master) can claim the site's routes (requires -site)")
	flag.StringVar(&o.wan, "wan", "", "multi-WAN uplinks in priority order (ADR-0052; IPv4 only; requires -gateway): up to 2 comma-separated iface[=gw], e.g. eth0=192.0.2.1,wwan0=198.51.100.1")
	flag.BoolVar(&o.verbose, "v", false, "debug logging")
	flag.DurationVar(&o.statusEvery, "status-every", 30*time.Second, "print status JSON at this interval (0 = never)")
	flag.Parse()

	level := slog.LevelInfo
	if o.verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)
	if err := run(o, log); err != nil {
		log.Error("opensase-client failed", "err", err)
		os.Exit(1)
	}
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return defaultHostname
	}
	return h
}

// stubPlatform implements mobile.Platform for the headless client: no UID attribution,
// sockets are marked with clientnet.MeshMark on Linux so they leave via the physical
// interface (ADR-0034), and events are printed as JSON lines on stdout.
type stubPlatform struct {
	verbose    bool
	onState    func(state string)
	onSnapshot func()
}

func (stubPlatform) ConnectionOwnerUID(int, string, int, string, int) int { return -1 }
func (stubPlatform) PackagesForUID(int) string                            { return "" }
func (stubPlatform) Protect(fd int) bool {
	return clientnet.MarkSocket(fd, clientnet.MeshMark) == nil
}

// Device keys (ADR-0067): no security hardware here, so the core keeps the key in a file.

func (stubPlatform) CreateDeviceKey(string, []byte) ([]byte, error) {
	return nil, errors.ErrUnsupported
}

func (stubPlatform) SignWithDeviceKey(string, []byte) ([]byte, error) {
	return nil, errors.ErrUnsupported
}

func (stubPlatform) DeleteDeviceKey(string) error { return nil }

func (p stubPlatform) OnEvent(kind, payload string) {
	if kind == "snapshot" && p.onSnapshot != nil {
		p.onSnapshot()
	}
	if kind == "state" && p.onState != nil {
		var s struct {
			State string `json:"state"`
		}
		if json.Unmarshal([]byte(payload), &s) == nil {
			p.onState(s.State)
		}
	}
	switch kind {
	case "log":
		return // already printed by the slog handler
	case "stats":
		if !p.verbose {
			return
		}
	}
	fmt.Printf("{\"event\":%q,\"payload\":%s}\n", kind, payload)
}

func parseGatewayFlags(o options) (gwCIDRs []netip.Prefix, gnvCIDRs []netip.Prefix, gwMaps []gatewayMapping, err error) {
	if !gatewaySupported() && (o.gateway != "" || o.geneveListen != "" || o.gatewayRouted || o.gatewayMap != "" || o.geneveCIDRs != "" || o.healthListen != "" || o.site != "" || o.siteClaim || o.wan != "") {
		return nil, nil, nil, errors.New("gateway mode (-gateway, -geneve-listen, -gateway-routed, -gateway-map, -site, -wan) is only supported on Linux")
	}
	if o.gatewayRouted && o.gateway == "" {
		return nil, nil, nil, errors.New("-gateway-routed requires -gateway")
	}
	if o.gatewayMap != "" && !o.gatewayRouted {
		return nil, nil, nil, errors.New("-gateway-map requires -gateway-routed")
	}
	if o.site != "" && o.gateway == "" {
		return nil, nil, nil, errors.New("-site requires -gateway")
	}
	if o.siteClaim && o.site == "" {
		return nil, nil, nil, errors.New("-site-claim requires -site")
	}
	if o.wan != "" && o.gateway == "" {
		return nil, nil, nil, errors.New("-wan requires -gateway")
	}
	if o.geneveListen != "" && o.gateway == "" {
		return nil, nil, nil, errors.New("-geneve-listen requires -gateway")
	}
	if o.healthListen != "" && o.gateway == "" {
		return nil, nil, nil, errors.New("-health-listen requires -gateway")
	}
	if o.geneveListen != "" && o.geneveCIDRs == "" {
		return nil, nil, nil, errors.New("-geneve-listen requires -geneve-cidrs")
	}
	if o.geneveCIDRs != "" && o.geneveListen == "" {
		return nil, nil, nil, errors.New("-geneve-cidrs requires -geneve-listen")
	}
	if o.gateway != "" {
		if gwCIDRs, err = parseGatewayCIDRs(o.gateway); err != nil {
			return nil, nil, nil, err
		}
	}
	if o.gatewayMap != "" {
		if gwMaps, err = parseGatewayMap(o.gatewayMap, gwCIDRs); err != nil {
			return nil, nil, nil, err
		}
	}
	if o.wan != "" {
		if _, err = parseWAN(o.wan); err != nil {
			return nil, nil, nil, err
		}
	}
	if o.geneveCIDRs != "" {
		if gnvCIDRs, err = parseGatewayCIDRs(o.geneveCIDRs); err != nil {
			return nil, nil, nil, err
		}
		if err := validateGeneveCIDRs(gwCIDRs, gnvCIDRs); err != nil {
			return nil, nil, nil, err
		}
	}
	return gwCIDRs, gnvCIDRs, gwMaps, nil
}

func run(o options, log *slog.Logger) error {
	gwCIDRs, gnvCIDRs, gwMaps, err := parseGatewayFlags(o)
	if err != nil {
		return err
	}
	var wanUplinks []clientnet.Uplink
	if o.wan != "" {
		if wanUplinks, err = parseWAN(o.wan); err != nil {
			return err
		}
	}
	if o.gateway != "" {
		o.routes = true
		if o.gatewayRouted {
			log.Warn("routed mode active: Control Plane must authorise the CIDRs (a routed site, or opensasectl device-routes) or the Edge drops the traffic")
		}
	}
	if err := os.MkdirAll(o.state, 0o700); err != nil {
		return err
	}
	if o.ca != "" {
		pemBytes, err := os.ReadFile(o.ca) //nolint:gosec // G304: -ca is an operator-supplied flag
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(o.state, "bootstrap-ca.pem"), pemBytes, 0o600); err != nil { //nolint:gosec // G703: -state is an operator-supplied flag
			return err
		}
	}
	var tunnelUp atomic.Bool
	snapshots := make(chan struct{}, 1) // coalesced "snapshot" events (ADR-0054)
	eng, err := mobile.NewEngine(o.state, stubPlatform{
		verbose: o.verbose,
		onState: func(st string) {
			tunnelUp.Store(st == mobile.StateConnected)
		},
		onSnapshot: func() {
			select {
			case snapshots <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		return err
	}
	eng.SetLogHandler(log.Handler())
	if o.transport != "" {
		if err := eng.SetTransport(o.transport); err != nil {
			return err
		}
	}
	if o.site != "" {
		site := strings.TrimSpace(o.site)
		eng.SetEnrollRequestHook(func(r *api.EnrollRequest) { r.Site = site })
		if eng.IsEnrolled() {
			log.Info("already enrolled: -site is used only at enrolment; change site connectors with opensasectl site set", "site", site)
		}
	}
	if err := writeSiteClaim(o.state, siteClaimValue(o), toAPISiteMappings(gwMaps)); err != nil {
		return fmt.Errorf("site claim: %w", err)
	}

	// Device posture (ADR-0035), as the desktop daemon reports it. The Control Plane gates
	// features on the client version in it: without a report, isolate rules arrive as block
	// (ADR-0059).
	if b, err := json.Marshal(posture.Collect()); err != nil {
		log.Warn("marshal posture", "err", err)
	} else if err := eng.SetPosture(string(b)); err != nil {
		log.Warn("set posture", "err", err)
	}
	if !eng.IsEnrolled() {
		key, src, err := provisioningKey(o, os.Getenv, os.ReadFile)
		if err != nil {
			return err
		}
		if src == "-key" {
			log.Warn("provisioning key passed with -key is visible to other users (ps, docker inspect); use -key-file or $" + envProvisioningKey)
		}
		if !o.enroll || o.control == "" || key == "" {
			return errors.New("not enrolled: run with -enroll -control URL and -key-file FILE or $" + envProvisioningKey)
		}
		if err := eng.Enroll(o.control, key, o.name); err != nil {
			return err
		}
	}
	if err := os.Unsetenv(envProvisioningKey); err != nil {
		log.Warn("clear provisioning key from environment", "err", err)
	}

	cfgJSON, err := eng.TunnelConfig()
	if err != nil {
		return fmt.Errorf("session setup: %w", err)
	}
	var tc struct {
		IPv4 string   `json:"ipv4"`
		IPv6 string   `json:"ipv6"`
		DNS  []string `json:"dns"`
		MTU  int      `json:"mtu"`
	}
	if err := json.Unmarshal([]byte(cfgJSON), &tc); err != nil {
		return err
	}
	dev, err := clientnet.CreateTUN(o.tunName, tc.MTU)
	if err != nil {
		return fmt.Errorf("create TUN %s: %w", o.tunName, err)
	}
	name, err := dev.Name()
	if err != nil {
		dev.Close()
		return err
	}

	killSwitch := shouldEnableKillSwitch(o, eng.KillSwitch())
	if o.routes && !o.killSwitch && o.gateway == "" && eng.KillSwitch() {
		log.Warn("kill switch disabled by -kill-switch=false; traffic may leak outside the tunnel")
	}

	var meshMark uint32
	if runtime.GOOS == "linux" {
		meshMark = clientnet.MeshMark
	}

	bypassHosts := eng.BypassHosts()
	var wanBypass []netip.Addr
	var wanResolved map[string]string
	if len(wanUplinks) > 0 {
		wanBypass = clientnet.ResolveBypass(context.Background(), bypassHosts)
		wanResolved = resolveHostIPv4(context.Background(), bypassHosts)
	}

	netCfg := clientnet.Config{
		Dev:        name,
		IPv4:       tc.IPv4,
		IPv6:       tc.IPv6,
		MTU:        tc.MTU,
		Bypass:     bypassHosts,
		DNS:        tc.DNS,
		KillSwitch: killSwitch,
		MeshMark:   meshMark,
	}
	if o.gateway == "" {
		// ADR-0054. Gateways route their own subnets and keep everything else in the tunnel.
		netCfg.LocalNetworks = eng.LocalNetworks()
		netCfg.LocalDomains, netCfg.LocalMDNS = eng.LocalNames() // ADR-0058
	}

	var undo func()
	defer func() {
		if undo != nil {
			undo()
		}
	}()
	if o.routes {
		undo, err = clientnet.Configure(context.Background(), dev, netCfg, log)
		if err != nil {
			dev.Close()
			return err
		}
	} else {
		clientnet.PrintRouteInstructions(netCfg)
	}

	if runtime.GOOS == "linux" {
		eng.SetSocketMark(clientnet.MeshMark) // mesh UDP socket passes the kill switch (ADR-0034)
	}
	if gwCIDRs != nil {
		siteNets := slices.Clone(gwCIDRs)
		for _, m := range gwMaps {
			siteNets = append(siteNets, m.mappedTo)
		}
		closeExit, err := startSiteExit(eng, tc.MTU, siteNets, meshMark, log)
		if err != nil {
			dev.Close()
			return fmt.Errorf("site exit: %w", err)
		}
		defer closeExit()
	}
	if err := eng.StartDevice(dev, o.network); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if gwCIDRs != nil {
		cleanup, err := setupGatewayPlatform(ctx, gatewayConfig{
			name:          name,
			gwCIDRs:       gwCIDRs,
			gwMaps:        gwMaps,
			gnvCIDRs:      gnvCIDRs,
			dns:           tc.DNS,
			geneveListen:  o.geneveListen,
			gatewayRouted: o.gatewayRouted,
		}, log)
		if err != nil {
			eng.Stop()
			return fmt.Errorf("workload gateway: %w", err)
		}
		defer cleanup()
	}
	var uplinkStatusFn func() uplinkStatus
	if len(wanUplinks) > 0 {
		wanBypass = mergeIPv4Literals(wanBypass, eng.BypassHosts())
		wanMon, wanCleanup, err := startWAN(ctx, wanUplinks, wanBypass, wanResolved, meshMark != 0, eng, log)
		if err != nil {
			eng.Stop()
			return err
		}
		defer wanCleanup()
		uplinkStatusFn = wanMon.Status
	}
	if o.healthListen != "" {
		healthSrv, err := startHealthServer(ctx, o.healthListen, tunnelUp.Load, uplinkStatusFn, log)
		if err != nil {
			eng.Stop()
			return fmt.Errorf("health server: %w", err)
		}
		defer healthSrv.Close()
		log.Info("health server active", "listen", o.healthListen)
	}
	fmt.Println(eng.Status())
	if o.renewNow {
		renewNow(eng, log)
	}
	var tick <-chan time.Time
	if o.statusEvery > 0 {
		t := time.NewTicker(o.statusEvery)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-ctx.Done():
			log.Info("shutting down")
			eng.Stop()
			return nil
		case <-tick:
			fmt.Println(eng.Status())
		case <-snapshots:
			if !o.routes || o.gateway != "" {
				continue
			}
			next := netCfg
			next.LocalNetworks = eng.LocalNetworks()
			next.LocalDomains, next.LocalMDNS = eng.LocalNames()
			next.KillSwitch = shouldEnableKillSwitch(o, eng.KillSwitch())
			if !clientnet.NetworkSettingsChanged(netCfg, next) {
				continue
			}
			// Same as the desktop daemon. On a failure this process ends, and with it the block.
			if undo == nil {
				undo = func() {}
			}
			undo, err = clientnet.Reapply(ctx, netCfg, next, undo,
				func(ctx context.Context, c clientnet.Config) (func(), error) {
					return clientnet.Configure(ctx, dev, c, log)
				},
				func(ctx context.Context, c clientnet.Config) (func(), error) {
					return clientnet.HoldKillSwitch(ctx, c, log)
				})
			if errors.Is(err, clientnet.ErrKeptOld) {
				log.Error("new network settings not applied; the previous ones stay active", "err", err)
				continue
			}
			if err != nil {
				eng.Stop()
				return fmt.Errorf("re-apply network settings: %w", err)
			}
			netCfg = next
			log.Info("network settings re-applied", "localNetworks", len(next.LocalNetworks), "killSwitch", next.KillSwitch)
		}
	}
}

// renewer is the part of mobile.Engine used by renewNow.
type renewer interface {
	RenewNow(ctx context.Context) error
	Status() string
}

// renewNow renews the device certificate once. A failure is logged only: the tunnel keeps
// running on the current (still valid) certificate and the engine's renewal loop retries
// with backoff.
func renewNow(eng renewer, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := eng.RenewNow(ctx); err != nil {
		log.Warn("certificate renewal failed; keeping the current certificate, will retry", "err", err)
		return
	}
	log.Info("certificate renewed (-renew-now)")
	fmt.Println(eng.Status())
}

// provisioningKey returns the key and where it came from: -key-file, then the environment,
// then -key.
func provisioningKey(o options, getenv func(string) string, readFile func(string) ([]byte, error)) (key, src string, err error) {
	if o.keyFile != "" {
		b, err := readFile(o.keyFile)
		if err != nil {
			return "", "", fmt.Errorf("read -key-file: %w", err)
		}
		k := strings.TrimSpace(string(b))
		clear(b)
		if k == "" {
			return "", "", errors.New("-key-file is empty")
		}
		return k, "-key-file", nil
	}
	if k := strings.TrimSpace(getenv(envProvisioningKey)); k != "" {
		return k, "env", nil
	}
	if o.key != "" {
		return o.key, "-key", nil
	}
	return "", "", nil
}

// shouldEnableKillSwitch reports whether the OS kill switch should be installed for this
// run: enabled when allowed by both -kill-switch and tenant policy, and disabled in
// Workload Gateway mode (which manages forwarding via OSASE_GW_FWD and serves local
// health and GENEVE endpoints outside the tunnel).
func shouldEnableKillSwitch(o options, policyKillSwitch bool) bool {
	if !o.killSwitch || o.gateway != "" {
		return false
	}
	return policyKillSwitch
}
