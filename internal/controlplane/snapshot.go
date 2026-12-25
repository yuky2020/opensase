package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/netset"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/saas"
	"github.com/yuky2020/opensase/pkg/store"
	"github.com/yuky2020/opensase/pkg/tunneladdr"
)

// effectiveExcluded returns the networks kept outside the tunnel for tp (ADR-0054):
// nil when full tunnel is enforced, the default list when empty, or a copy of the tenant's list.
func effectiveExcluded(tp api.TenantPolicy) []string {
	if tp.EnforceFullTunnel {
		return nil
	}
	if len(tp.ExcludedNetworks) == 0 {
		return netset.DefaultExcluded()
	}
	return slices.Clone(tp.ExcludedNetworks)
}

// MergeLayers builds the firewall and DNS sections of a device Snapshot from the tenant layer
// and the user's layer:
//
//   - tenant rules are forced to Source=tenant;
//   - user rules are forced to Source=user and dropped entirely unless AllowUserRules;
//   - tenant Apps are mandatory: user Apps (only if AllowUserRules) add packages the tenant
//     did not set and never override a tenant entry (security review D1, ADR-0012); the
//     tenant's package names are listed, sorted, in FirewallPolicy.TenantApps;
//   - DefaultAction, AllowUserRules, Lockdown and DNS come from the tenant only.
//
// An empty DefaultAction fails closed (block). ur may be nil.
func MergeLayers(tp api.TenantPolicy, ur *api.UserRules) (policy.FirewallPolicy, policy.DNSPolicy) {
	fw := policy.FirewallPolicy{
		DefaultAction:     tp.DefaultAction,
		AllowUserRules:    tp.AllowUserRules,
		Lockdown:          tp.Lockdown,
		DisableKillSwitch: tp.DisableKillSwitch,
		ExcludedNetworks:  effectiveExcluded(tp),
		Rules:             make([]policy.Rule, 0, len(tp.Rules)),
		Apps:              make(map[string]policy.AppPolicy, len(tp.Apps)),
	}
	fw.LocalDomains, fw.LocalMDNS = effectiveLocalNames(tp)
	if fw.DefaultAction == "" {
		fw.DefaultAction = policy.ActionBlock
	}
	for _, r := range tp.Rules {
		r.Source = policy.SourceTenant
		fw.Rules = append(fw.Rules, r)
	}
	maps.Copy(fw.Apps, tp.Apps)
	// TenantApps tells evaluators which per-app entries are tenant mandates (D1).
	if len(tp.Apps) > 0 {
		fw.TenantApps = slices.Sorted(maps.Keys(tp.Apps))
	}
	if tp.AllowUserRules && ur != nil {
		for _, r := range ur.Rules {
			r.Source = policy.SourceUser
			r.Users, r.Groups = nil, nil // scoping is for tenant rules only (issue #68)
			fw.Rules = append(fw.Rules, r)
		}
		for pkg, ap := range ur.Apps {
			if _, mandated := tp.Apps[pkg]; !mandated {
				fw.Apps[pkg] = ap
			}
		}
	}
	dns := tp.DNS
	if dns.BlockResponse == "" {
		dns.BlockResponse = "nxdomain"
	}
	// Copy before appending so the tenant policy's slice is never shared.
	dns.Blocklists = append(slices.Clone(dns.Blocklists), saasBlocklists(tp.SaaS)...)
	return fw, dns
}

// saasBlocklists compiles a SaaS policy into one DNS blocklist per blocked catalog app
// (ADR-0017): every app in BlockApps, plus every app of BlockCategories not in AllowApps.
// Unknown IDs are skipped here; validateSaaS refuses them when the policy is stored.
func saasBlocklists(sp api.SaaSPolicy) []policy.Blocklist {
	var out []policy.Blocklist
	for _, a := range saas.Apps() {
		blocked := slices.Contains(sp.BlockApps, a.ID) ||
			slices.Contains(sp.BlockCategories, a.Category) && !slices.Contains(sp.AllowApps, a.ID)
		if !blocked {
			continue
		}
		bl := policy.Blocklist{ID: "saas:" + a.ID, Name: a.Name, Category: "saas:" + a.Category}
		for _, d := range a.Domains {
			bl.Domains = append(bl.Domains, "*."+d)
		}
		out = append(out, bl)
	}
	return out
}

// validateSaaS checks that a SaaS policy names only catalog apps and categories.
func validateSaaS(sp api.SaaSPolicy) error {
	for field, ids := range map[string][]string{"saas.blockApps": sp.BlockApps, "saas.allowApps": sp.AllowApps} {
		for i, id := range ids {
			if _, ok := saas.ByID(id); !ok {
				return &policy.ValidationError{Field: fmt.Sprintf("%s[%d]", field, i), Msg: fmt.Sprintf("unknown SaaS app %q", id)}
			}
		}
	}
	for i, c := range sp.BlockCategories {
		if !saas.IsCategory(c) {
			return &policy.ValidationError{Field: fmt.Sprintf("saas.blockCategories[%d]", i), Msg: fmt.Sprintf("unknown SaaS category %q", c)}
		}
	}
	return nil
}

// validateTenantPolicy compiles a throw-away snapshot to reject invalid policies early.
func validateTenantPolicy(tp api.TenantPolicy) error {
	for i, r := range tp.Rules {
		if r.Source != "" && r.Source != policy.SourceTenant {
			return &policy.ValidationError{Field: fmt.Sprintf("rules[%d].source", i), Msg: fmt.Sprintf("must be %q", policy.SourceTenant)}
		}
		switch r.Posture {
		case "", policy.PostureCompliant, policy.PostureNoncompliant:
		default:
			return &policy.ValidationError{Field: fmt.Sprintf("rules[%d].posture", i), Msg: fmt.Sprintf("invalid posture condition %q", r.Posture)}
		}
	}
	switch tp.DecideDefault {
	case "", policy.ActionAllow, policy.ActionBlock:
	default:
		return &policy.ValidationError{Field: "decideDefault", Msg: fmt.Sprintf("must be allow or block, got %q", tp.DecideDefault)}
	}
	if tp.DefaultAction != "" && tp.DefaultAction != policy.ActionAllow && tp.DefaultAction != policy.ActionBlock && tp.DefaultAction != policy.ActionAsk {
		return &policy.ValidationError{Field: "defaultAction", Msg: fmt.Sprintf("invalid action %q", tp.DefaultAction)}
	}
	if _, err := compileDecide(tp); err != nil {
		return err
	}
	if err := validatePrivateApps(tp.PrivateApps); err != nil {
		return err
	}
	if err := validateSaaS(tp.SaaS); err != nil {
		return err
	}
	if err := validateMesh(tp.Mesh); err != nil {
		return err
	}
	if err := validateForwardingRules(tp.Forwarding); err != nil {
		return err
	}
	if err := validatePosturePolicy(tp.Posture); err != nil {
		return err
	}
	if err := validateExcludedNetworks(tp.ExcludedNetworks); err != nil {
		return err
	}
	if err := validateLocalDomains(tp); err != nil {
		return err
	}
	fw, dns := MergeLayers(tp, nil)
	_, err := policy.Compile(&policy.Snapshot{SchemaVersion: policy.CurrentSchemaVersion, TenantID: "t", DeviceID: "d", Firewall: fw, DNS: dns,
		PrivateApps: stripUsers(tp.PrivateApps), Web: tp.Web, Categories: tp.Categories, IPS: tp.IPS, Forwarding: tp.Forwarding,
		MeshInbound: meshInbound(api.MeshPolicy{Rules: allTo(tp.Mesh.Rules)}, store.Device{}, nil)})
	return remapField(err, 0)
}

const maxExcludedNetworks = 64

// tunnelPrefixes always stay in the tunnel (ADR-0054): an excluded network may contain them,
// never lie inside them.
var tunnelPrefixes = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:5a5e::/32")}

// validateExcludedNetworks checks TenantPolicy.ExcludedNetworks (ADR-0054).
func validateExcludedNetworks(cidrs []string) error {
	if len(cidrs) > maxExcludedNetworks {
		return &policy.ValidationError{Field: "excludedNetworks", Msg: fmt.Sprintf("at most %d entries", maxExcludedNetworks)}
	}
	for i, entry := range cidrs {
		field := fmt.Sprintf("excludedNetworks[%d]", i)
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			return &policy.ValidationError{Field: field, Msg: fmt.Sprintf("invalid CIDR %q: %v", entry, err)}
		}
		if p.Addr().Zone() != "" {
			return &policy.ValidationError{Field: field, Msg: fmt.Sprintf("zone not allowed in %q", entry)}
		}
		if p.Addr().Is4In6() {
			return &policy.ValidationError{Field: field, Msg: fmt.Sprintf("IPv4-mapped IPv6 prefix %q not allowed", entry)}
		}
		if p.Masked().String() != entry {
			return &policy.ValidationError{Field: field, Msg: fmt.Sprintf("%q is not in canonical form (want %s)", entry, p.Masked())}
		}
		if p.Addr().Is4() && p.Bits() < 8 {
			return &policy.ValidationError{Field: field, Msg: fmt.Sprintf("IPv4 prefix %q must be at least /8", entry)}
		}
		if p.Addr().Is6() && p.Bits() < 7 {
			return &policy.ValidationError{Field: field, Msg: fmt.Sprintf("IPv6 prefix %q must be at least /7", entry)}
		}
		for _, tp := range tunnelPrefixes {
			if tp.Addr().Is4() == p.Addr().Is4() && tp.Bits() <= p.Bits() && tp.Contains(p.Addr()) {
				return &policy.ValidationError{Field: field, Msg: fmt.Sprintf("%q is inside the tunnel prefix %s", entry, tp)}
			}
		}
	}
	return nil
}

const maxMeshSelectorSites = 32

// validateMesh checks the mesh rules (ADR-0034, ADR-0053); the compiler checks protocols and ports.
func validateMesh(m api.MeshPolicy) error {
	seen := map[string]bool{}
	for i, r := range m.Rules {
		f := fmt.Sprintf("mesh.rules[%d]", i)
		if r.ID == "" || seen[r.ID] {
			return &policy.ValidationError{Field: f + ".id", Msg: "a unique id is required"}
		}
		seen[r.ID] = true
		for _, s := range []struct {
			name string
			sel  api.MeshSelector
		}{{"from", r.From}, {"to", r.To}} {
			sel := s.sel
			if !sel.All && len(sel.Users) == 0 && len(sel.Devices) == 0 && len(sel.Sites) == 0 {
				return &policy.ValidationError{Field: f + "." + s.name, Msg: "select all, some users, some devices or some sites"}
			}
			if len(sel.Sites) > maxMeshSelectorSites {
				return &policy.ValidationError{Field: f + "." + s.name + ".sites", Msg: fmt.Sprintf("at most %d sites per selector", maxMeshSelectorSites)}
			}
			for _, site := range sel.Sites {
				if strings.TrimSpace(site) == "" {
					return &policy.ValidationError{Field: f + "." + s.name + ".sites", Msg: "site entries must be non-empty"}
				}
			}
		}
	}
	return nil
}

func hasMeshSites(m api.MeshPolicy) bool {
	for _, r := range m.Rules {
		if len(r.From.Sites) > 0 || len(r.To.Sites) > 0 {
			return true
		}
	}
	return false
}

// findSite matches a site by ID first, then by name (mirroring store.findSiteByRefTx).
func findSite(sites []store.Site, ref string) (store.Site, bool) {
	for _, st := range sites {
		if st.ID == ref {
			return st, true
		}
	}
	for _, st := range sites {
		if st.Name == ref {
			return st, true
		}
	}
	return store.Site{}, false
}

// validateMeshSites checks that every site named in m exists in sites (by ID or name) and
// is in routed mode (ADR-0053).
func validateMeshSites(m api.MeshPolicy, sites []store.Site) error {
	for i, r := range m.Rules {
		f := fmt.Sprintf("mesh.rules[%d]", i)
		for _, s := range []struct {
			name string
			refs []string
		}{{"from", r.From.Sites}, {"to", r.To.Sites}} {
			for _, ref := range s.refs {
				st, ok := findSite(sites, ref)
				if !ok {
					return &policy.ValidationError{Field: f + "." + s.name + ".sites", Msg: fmt.Sprintf("unknown site %q", ref)}
				}
				if st.Mode != api.SiteModeRouted {
					return &policy.ValidationError{Field: f + "." + s.name + ".sites", Msg: fmt.Sprintf("site %q must be in routed mode", ref)}
				}
			}
		}
	}
	return nil
}

// allTo returns the rules with From and To set to all devices, so validation compiles every
// rule's protocol and ports even when a selector names only sites.
func allTo(rules []api.MeshRule) []api.MeshRule {
	out := slices.Clone(rules)
	for i := range out {
		out[i].From = api.MeshSelector{All: true}
		out[i].To = api.MeshSelector{All: true}
	}
	return out
}

// normalizePrivateApps defaults an empty ConnectorGroup to "default" (ADR-0013).
func normalizePrivateApps(apps []api.TenantPrivateApp) {
	for i := range apps {
		if apps[i].ConnectorGroup == "" {
			apps[i].ConnectorGroup = defaultGroup
		}
	}
}

// validatePrivateApps checks what policy.Compile does not: IDs are pki-valid identifiers,
// every app has at least one port and a valid connector group, and Users entries are
// non-empty. Compile then checks domains, port ranges and ID uniqueness.
func validatePrivateApps(apps []api.TenantPrivateApp) error {
	seen := make(map[string]bool, len(apps))
	for i, a := range apps {
		field := fmt.Sprintf("privateApps[%d]", i)
		switch {
		case !pki.ValidID(a.ID):
			return &policy.ValidationError{Field: field + ".id", Msg: "must match [a-zA-Z0-9][a-zA-Z0-9._-]*"}
		case seen[a.ID]:
			return &policy.ValidationError{Field: field + ".id", Msg: fmt.Sprintf("duplicate id %q", a.ID)}
		case len(a.Name) > maxNameLen:
			return &policy.ValidationError{Field: field + ".name", Msg: "longer than 128 characters"}
		case len(a.Domains) == 0:
			return &policy.ValidationError{Field: field + ".domains", Msg: "at least one domain is required"}
		case len(a.Ports) == 0 && len(a.UDPPorts) == 0:
			return &policy.ValidationError{Field: field + ".ports", Msg: "at least one TCP or UDP port is required"}
		case !pki.ValidID(a.ConnectorGroup):
			return &policy.ValidationError{Field: field + ".connectorGroup", Msg: "must match [a-zA-Z0-9][a-zA-Z0-9._-]*"}
		}
		switch a.Posture {
		case "", policy.PostureCompliant, policy.PostureNoncompliant:
		default:
			return &policy.ValidationError{Field: field + ".posture", Msg: fmt.Sprintf("invalid posture condition %q", a.Posture)}
		}
		seen[a.ID] = true
		for j, p := range a.Ports {
			if p.From == 0 {
				return &policy.ValidationError{Field: fmt.Sprintf("%s.ports[%d]", field, j), Msg: "port 0 is not valid"}
			}
		}
		for j, p := range a.UDPPorts {
			if p.From == 0 {
				return &policy.ValidationError{Field: fmt.Sprintf("%s.udpPorts[%d]", field, j), Msg: "port 0 is not valid"}
			}
		}
		for j, u := range a.Users {
			if strings.TrimSpace(u) == "" {
				return &policy.ValidationError{Field: fmt.Sprintf("%s.users[%d]", field, j), Msg: "empty"}
			}
		}
	}
	return nil
}

// stripUsers returns the apps without their entitlement lists.
func stripUsers(apps []api.TenantPrivateApp) []policy.PrivateApp {
	if len(apps) == 0 {
		return nil
	}
	out := make([]policy.PrivateApp, 0, len(apps))
	for _, a := range apps {
		out = append(out, a.PrivateApp)
	}
	return out
}

// entitledApps returns the private apps user u may reach on a device with compliance status compliant:
// those matching the posture condition, and with an empty Users list or listing u's ID or email.
// Users is stripped.
func entitledApps(apps []api.TenantPrivateApp, u store.User, compliant bool) []policy.PrivateApp {
	var out []policy.PrivateApp
	for _, a := range apps {
		if a.Posture == policy.PostureCompliant && !compliant {
			continue
		}
		if a.Posture == policy.PostureNoncompliant && compliant {
			continue
		}
		ok := len(a.Users) == 0
		for _, x := range a.Users {
			if x == u.ID || (u.Email != "" && strings.EqualFold(x, u.Email)) {
				ok = true
				break
			}
		}
		if ok {
			out = append(out, a.PrivateApp)
		}
	}
	return out
}

var ruleIndex = regexp.MustCompile(`^firewall\.rules\[(\d+)\]`)

// remapField rewrites a ValidationError field of the compiled snapshot to the path in the
// request body: "firewall." is dropped (TenantPolicy and UserRules are flat), and rule
// indexes are shifted by skip (the tenant rules that precede user rules in the merge).
func remapField(err error, skip int) error {
	var ve *policy.ValidationError
	if !errors.As(err, &ve) {
		return err
	}
	f := ve.Field
	if m := ruleIndex.FindStringSubmatch(f); m != nil {
		n, _ := strconv.Atoi(m[1])
		f = fmt.Sprintf("rules[%d]", n-skip) + f[len(m[0]):]
	} else {
		f = strings.TrimPrefix(f, "firewall.")
	}
	return &policy.ValidationError{Field: f, Msg: ve.Msg}
}

// validateUserRules checks the user layer on top of the tenant layer.
func validateUserRules(tp api.TenantPolicy, ur api.UserRules) error {
	for i, r := range ur.Rules {
		if r.Source != "" && r.Source != policy.SourceUser {
			return &policy.ValidationError{Field: fmt.Sprintf("rules[%d].source", i), Msg: fmt.Sprintf("must be %q", policy.SourceUser)}
		}
	}
	fw, dns := MergeLayers(tp, &ur)
	_, err := policy.Compile(&policy.Snapshot{SchemaVersion: policy.CurrentSchemaVersion, TenantID: "t", DeviceID: "d", Firewall: fw, DNS: dns})
	return remapField(err, len(tp.Rules))
}

// tenantPolicy returns the stored tenant layer, or the zero policy (default block).
func (s *Server) tenantPolicy(ctx context.Context, tenantID string) (api.TenantPolicy, error) {
	tp, err := s.cfg.Store.GetTenantPolicy(ctx, tenantID)
	if errors.Is(err, store.ErrNotFound) {
		return api.TenantPolicy{}, nil
	}
	return tp, err
}

// compileDevices builds, signs and stores a new snapshot for each device, then wakes
// long-pollers. Devices must belong to one tenant.
func (s *Server) compileDevices(ctx context.Context, tenantID string, devs []store.Device) (map[string]store.SnapshotRecord, error) {
	tp, err := s.tenantPolicy(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	hasExcluded := len(effectiveExcluded(tp)) > 0
	var exempt []string // names that must never be "unknown" (design: exempt hosts)
	if len(devs) > 0 && usesUnknown(tp) {
		if exempt, err = s.unknownExemptHosts(ctx, tenantID); err != nil {
			return nil, err
		}
	}
	var sites []store.Site
	if len(devs) > 0 {
		sites, err = s.cfg.Store.ListSites(ctx, tenantID)
		if err != nil {
			return nil, fmt.Errorf("list sites: %w", err)
		}
	}
	var tunnelNetworks []string
	if len(devs) > 0 && hasExcluded {
		routes, err := s.cfg.Store.TenantDeviceRoutes(ctx, tenantID)
		if err != nil {
			return nil, fmt.Errorf("tenant device routes: %w", err)
		}
		for _, st := range sites {
			if st.Mode == api.SiteModeRouted {
				routes = append(routes, st.Routes()...)
			}
		}
		tunnelNetworks = netset.Strings(netset.Normalize(append(routes, tunnelPrefixes...)))
	}
	rules := map[string]*api.UserRules{}
	users := map[string]store.User{} // user ID -> user, for private app entitlement
	out := make(map[string]store.SnapshotRecord, len(devs))
	for _, d := range devs {
		if d.TenantID != tenantID {
			return nil, fmt.Errorf("device %s is not in tenant %s", d.ID, tenantID)
		}
		// The caller may have read d before an event required a new sign-in (ADR-0066).
		cur, err := s.cfg.Store.GetDevice(ctx, d.ID)
		if err != nil {
			return nil, fmt.Errorf("load device %s: %w", d.ID, err)
		}
		d.AuthAt, d.SignInSince = cur.AuthAt, cur.SignInSince
		dp, err := s.cfg.Store.DevicePosture(ctx, d.ID)
		var failing []string
		clientVersion := "" // "" until the device reports posture: treated as an old client
		now := s.now().UTC().Truncate(time.Second)
		if errors.Is(err, store.ErrNotFound) {
			// A device created less than 10 minutes ago with no report is treated as compliant (grace period, ADR-0035).
			if now.Sub(d.CreatedAt) >= 10*time.Minute {
				failing = postureFailing(tp.Posture, nil)
			}
		} else if err != nil {
			return nil, fmt.Errorf("load posture for device %s: %w", d.ID, err)
		} else {
			failing = postureFailing(tp.Posture, &dp.Posture)
			clientVersion = dp.ClientVersion
		}
		compliant := len(failing) == 0

		ur, ok := rules[d.UserID]
		if !ok {
			r, err := s.cfg.Store.GetUserRules(ctx, tenantID, d.UserID)
			switch {
			case err == nil:
				ur = &r
			case !errors.Is(err, store.ErrNotFound):
				return nil, err
			}
			rules[d.UserID] = ur
		}
		fw, dns := MergeLayers(tp, ur)
		if len(exempt) > 0 {
			allow := slices.Clone(dns.AllowDomains)
			for _, h := range exempt {
				if !slices.Contains(allow, h) {
					allow = append(allow, h)
				}
			}
			dns.AllowDomains = allow
		}
		fw.TunnelNetworks = tunnelNetworks

		// Filter tenant rules by device posture condition:
		// PostureCompliant is kept only when compliant, PostureNoncompliant only when !compliant.
		// Rule.Posture is cleared in the compiled snapshot.
		var filteredRules []policy.Rule
		for _, r := range fw.Rules {
			if r.Source == policy.SourceTenant {
				if r.Posture == policy.PostureCompliant && !compliant {
					continue
				}
				if r.Posture == policy.PostureNoncompliant && compliant {
					continue
				}
				r.Posture = policy.PostureAny
			}
			filteredRules = append(filteredRules, r)
		}
		fw.Rules = filteredRules

		var forwarding []policy.ForwardingRule
		if needsUserScope(tp) {
			u, err := s.cfg.Store.GetUser(ctx, tenantID, d.UserID)
			if err != nil {
				return nil, fmt.Errorf("load user %s: %w", d.UserID, err)
			}
			groups, err := s.cfg.Store.UserGroups(ctx, d.UserID)
			if err != nil {
				return nil, err
			}
			fw.Rules = scopeRules(fw.Rules, u, groups)
			forwarding = scopeForwarding(tp.Forwarding, u, groups, compliant)
		} else {
			forwarding = scopeForwarding(tp.Forwarding, store.User{}, nil, compliant)
		}

		var apps []policy.PrivateApp
		if len(tp.PrivateApps) > 0 {
			u, ok := users[d.UserID]
			if !ok {
				var err error
				if u, err = s.cfg.Store.GetUser(ctx, tenantID, d.UserID); err != nil {
					return nil, fmt.Errorf("load user %s: %w", d.UserID, err)
				}
				users[d.UserID] = u
			}
			apps = entitledApps(tp.PrivateApps, u, compliant)
		}

		snapFW := fw
		snapApps := apps
		snapMesh := meshInbound(tp.Mesh, d, sites)
		snapDirect := tp.Mesh.DirectLinks
		snapEgress := siteEgress(sites, d, clientVersion)
		var postureFailingList []string
		if !compliant {
			postureFailingList = failing
		}

		authAt := d.AuthAt
		restricted := !compliant && tp.Posture.Restrict
		var signIn []policy.Match // where the owner signs in again, if required
		if d.SignInRequired() {
			restricted = true
			if signIn, err = s.signInPages(ctx, tenantID); err != nil {
				return nil, err
			}
			if semverAtLeast(clientVersion, stepUpMinClientVersion) {
				signIn = append(signIn, policy.Match{
					Protocols: []string{"tcp"}, Ports: []policy.PortRange{{From: 80, To: 80}, {From: 443, To: 443}},
					AuthMaxAge: signInAskMaxAge,
				})
				authAt = time.Time{} // unknown: the last rule never allows, it makes the client ask for a sign-in
			}
		}
		if restricted {
			snapFW = s.restrictedFirewall(tp, tunnelNetworks, signIn)
			snapApps = nil
			snapMesh = nil
			snapEgress = ""
			snapDirect = false
		}

		exp := now.Add(s.cfg.SnapshotTTL)
		rec, err := s.cfg.Store.SaveSnapshot(ctx, d.ID, now, exp, func(v uint64) ([]byte, error) {
			snap := &policy.Snapshot{
				SchemaVersion:   policy.CurrentSchemaVersion,
				Version:         v,
				TenantID:        d.TenantID,
				UserID:          d.UserID,
				DeviceID:        d.ID,
				IssuedAt:        now,
				ExpiresAt:       exp,
				Firewall:        snapFW,
				DNS:             dns,
				PrivateApps:     snapApps,
				Web:             tp.Web,
				Categories:      append(slices.Clone(tp.Categories), listCategories(tenantID, tp)...),
				SafeSearch:      tp.SafeSearch,
				MeshInbound:     snapMesh,
				MeshDirectLinks: snapDirect,
				IPS:             tp.IPS,
				Forwarding:      forwarding,
				SiteEgress:      snapEgress,
				PostureFailing:  postureFailingList,
				AuthAt:          authAt,
			}
			if !isolateCapable(clientVersion) {
				downgradeIsolate(snap) // ADR-0059: older clients do not know isolate
			}
			env, err := policy.Sign(snap, s.cfg.SigningKeyID, s.cfg.SigningKey)
			if err != nil {
				return nil, err
			}
			return json.Marshal(env)
		})
		if err != nil {
			s.obs.compileFail.Inc()
			return nil, fmt.Errorf("compile snapshot for device %s: %w", d.ID, err)
		}
		out[d.ID] = rec
		s.wake(ctx, d.ID)
	}
	s.log.InfoContext(ctx, "snapshots compiled", "tenant", tenantID, "devices", len(devs))
	return out, nil
}

// stepUpMinClientVersion is the first client that knows Match.AuthMaxAge (ADR-0048). An older one
// would read such a rule as a plain allow rule.
const stepUpMinClientVersion = "1.1.0-rc.1"

// signInAskMaxAge is the shortest valid Match.AuthMaxAge, in seconds.
const signInAskMaxAge = 300

// restrictedFirewall is the firewall of a device that is not compliant (ADR-0035) or needs a new
// sign-in (ADR-0066). Everything is blocked except DNS to the tunnel resolver, the Control Plane,
// the remediation domains and the matches in signIn.
func (s *Server) restrictedFirewall(tp api.TenantPolicy, tunnelNetworks []string, signIn []policy.Match) policy.FirewallPolicy {
	var rules []policy.Rule
	allow := func(id string, m policy.Match) {
		rules = append(rules, policy.Rule{ID: id, Source: policy.SourceTenant, Priority: len(rules) + 1, Action: policy.ActionAllow, Match: m})
	}
	allow("posture:dns", policy.Match{
		Protocols: []string{"udp", "tcp"},
		CIDRs:     []string{tunneladdr.EdgeIPv4.String() + "/32", tunneladdr.EdgeIPv6.String() + "/128"},
		Ports:     []policy.PortRange{{From: 53, To: 53}},
	})
	// Assumption: the Control Plane host is that of s.cfg.ControlURL, or 127.0.0.1 if unconfigured.
	cp, ok := matchURL(s.cfg.ControlURL)
	if !ok {
		cp = policy.Match{Protocols: []string{"tcp"}, CIDRs: []string{"127.0.0.1/32"}, Ports: []policy.PortRange{{From: 443, To: 443}}}
	}
	allow("posture:controlplane", cp)
	if len(tp.Posture.RemediationDomains) > 0 {
		allow("posture:remediation", policy.Match{Domains: tp.Posture.RemediationDomains})
	}
	for i, m := range signIn {
		allow(fmt.Sprintf("signin:%d", i+1), m)
	}
	fw := policy.FirewallPolicy{
		DefaultAction:     policy.ActionBlock,
		AllowUserRules:    false,
		Lockdown:          tp.Lockdown, // never weaker than the normal snapshot
		DisableKillSwitch: tp.DisableKillSwitch,
		ExcludedNetworks:  effectiveExcluded(tp),
		TunnelNetworks:    tunnelNetworks,
		Rules:             rules,
	}
	fw.LocalDomains, fw.LocalMDNS = effectiveLocalNames(tp)
	return fw
}

// matchURL matches TCP connections to the host and port of an http or https URL.
func matchURL(raw string) (policy.Match, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return policy.Match{}, false
	}
	port := uint16(443)
	if u.Scheme == "http" {
		port = 80
	}
	if p, err := strconv.ParseUint(u.Port(), 10, 16); err == nil && p > 0 {
		port = uint16(p)
	}
	m := policy.Match{Protocols: []string{"tcp"}, Ports: []policy.PortRange{{From: port, To: port}}}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		m.CIDRs = []string{netip.PrefixFrom(ip.WithZone(""), ip.BitLen()).String()}
	} else {
		m.Domains = []string{strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))}
	}
	return m, true
}

// signInPages matches the sign-in pages of the tenant's identity provider: the host of the OpenID
// issuer or of the SAML sign-in address. A provider that loads parts of its pages from other
// hosts needs those in the remediation domains.
func (s *Server) signInPages(ctx context.Context, tenantID string) ([]policy.Match, error) {
	var urls []string
	o, err := s.cfg.Store.GetTenantOIDC(ctx, tenantID)
	switch {
	case err == nil:
		urls = append(urls, o.Issuer)
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	sm, err := s.cfg.Store.GetTenantSAML(ctx, tenantID)
	switch {
	case err == nil:
		ed, err := parseAndValidateIDPMetadata([]byte(sm.IDPMetadata))
		if err != nil {
			s.log.WarnContext(ctx, "the sign-in address is not in the SAML metadata", "tenant", tenantID, "err", err)
			break
		}
		for _, desc := range ed.IDPSSODescriptors {
			for _, ep := range desc.SingleSignOnServices {
				urls = append(urls, ep.Location)
			}
		}
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	var out []policy.Match
	for _, raw := range urls {
		m, ok := matchURL(raw)
		if ok && !slices.ContainsFunc(out, func(o policy.Match) bool { return reflect.DeepEqual(o, m) }) {
			out = append(out, m)
		}
	}
	return out, nil
}

// recompileSiteRules rebuilds the tenant's snapshots after a site change when a mesh rule
// names a site (ADR-0053) or the tenant excludes local networks (ADR-0054).
func (s *Server) recompileSiteRules(ctx context.Context, tenantID string) error {
	tp, err := s.tenantPolicy(ctx, tenantID)
	if err != nil {
		return err
	}
	if !hasMeshSites(tp.Mesh) && len(effectiveExcluded(tp)) == 0 {
		return nil
	}
	return s.recompileTenant(ctx, tenantID)
}

// recompileTenant rebuilds snapshots for every non-revoked device of tenantID.
func (s *Server) recompileTenant(ctx context.Context, tenantID string) error {
	devs, err := s.cfg.Store.ListDevices(ctx, store.DeviceFilter{TenantID: tenantID})
	if err != nil {
		return err
	}
	if len(devs) == 0 {
		return nil
	}
	_, err = s.compileDevices(ctx, tenantID, devs)
	return err
}

// refreshExpiring re-signs snapshots that pass half their lifetime.
func (s *Server) refreshExpiring(ctx context.Context) error {
	act, err := s.cfg.Store.ActiveSnapshots(ctx)
	if err != nil {
		return err
	}
	limit := s.now().Add(s.cfg.SnapshotTTL / 2)
	byTenant := map[string][]store.Device{}
	for _, a := range act {
		if a.Snapshot.ExpiresAt.Before(limit) {
			byTenant[a.Device.TenantID] = append(byTenant[a.Device.TenantID], a.Device)
		}
	}
	for t, devs := range byTenant {
		if _, err := s.compileDevices(ctx, t, devs); err != nil {
			return err
		}
	}
	return nil
}

// notifier wakes long-pollers waiting for a device's next snapshot.
type notifier struct {
	mu sync.Mutex
	ch map[string]chan struct{}
}

func newNotifier() *notifier { return &notifier{ch: map[string]chan struct{}{}} }

// wait returns a channel that is closed on the next notify(deviceID).
func (n *notifier) wait(deviceID string) <-chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, ok := n.ch[deviceID]
	if !ok {
		c = make(chan struct{})
		n.ch[deviceID] = c
	}
	return c
}

// notifyAll wakes every waiter, after cross-replica wake-ups may have been lost.
func (n *notifier) notifyAll() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, c := range n.ch {
		close(c)
		delete(n.ch, k)
	}
}

// wake wakes the long-pollers waiting for key on this replica and, through the store, on the
// other Control Plane replicas (ADR-0033).
func (s *Server) wake(ctx context.Context, key string) {
	s.notify.notify(key)
	if err := s.cfg.Store.Publish(context.WithoutCancel(ctx), key); err != nil {
		s.log.WarnContext(ctx, "wake-up not published to the other replicas", "err", err)
	}
}

func (n *notifier) notify(deviceID string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if c, ok := n.ch[deviceID]; ok {
		close(c)
		delete(n.ch, deviceID)
	}
}

// compiledCache keeps the compiled form of each device's latest snapshot for /v1/decide.
type compiledCache struct {
	mu sync.Mutex
	m  map[string]*compiledEntry
}

type compiledEntry struct {
	version uint64
	c       *policy.Compiled
}

func newCompiledCache() *compiledCache { return &compiledCache{m: map[string]*compiledEntry{}} }

func (cc *compiledCache) get(rec store.SnapshotRecord) (*policy.Compiled, error) {
	cc.mu.Lock()
	e, ok := cc.m[rec.DeviceID]
	cc.mu.Unlock()
	if ok && e.version == rec.Version {
		return e.c, nil
	}
	var env policy.Envelope
	if err := json.Unmarshal(rec.Envelope, &env); err != nil {
		return nil, err
	}
	// The envelope was signed by this server; decoding the payload directly is enough.
	var snap policy.Snapshot
	if err := json.Unmarshal(env.Payload, &snap); err != nil {
		return nil, err
	}
	c, err := policy.Compile(&snap)
	if err != nil {
		return nil, err
	}
	cc.mu.Lock()
	cc.m[rec.DeviceID] = &compiledEntry{version: rec.Version, c: c}
	cc.mu.Unlock()
	return c, nil
}

// decideEntry is the compiled cloud-only decision data of a tenant.
type decideEntry struct {
	version uint64           // tenant policy version it was built from (ADR-0033)
	domains *policy.Compiled // EvaluateDNS over DecideBlockDomains
	cidrs   []netip.Prefix
	def     policy.Action
}

func compileDecide(tp api.TenantPolicy) (*decideEntry, error) {
	e := &decideEntry{def: tp.DecideDefault}
	if e.def == "" {
		e.def = policy.ActionBlock // fail closed
	}
	// Reuse the policy package's domain matcher ("example.com" exact, "*.example.com" suffix).
	c, err := policy.Compile(&policy.Snapshot{
		SchemaVersion: policy.CurrentSchemaVersion, TenantID: "t", DeviceID: "d",
		Firewall: policy.FirewallPolicy{DefaultAction: policy.ActionAllow},
		DNS:      policy.DNSPolicy{BlockDomains: tp.DecideBlockDomains},
	})
	if err != nil {
		var ve *policy.ValidationError
		if errors.As(err, &ve) {
			return nil, &policy.ValidationError{Field: strings.Replace(ve.Field, "dns.blockDomains", "decideBlockDomains", 1), Msg: ve.Msg}
		}
		return nil, err
	}
	e.domains = c
	for i, s := range tp.DecideBlockCIDRs {
		p, err := parseDecidePrefix(s)
		if err != nil {
			return nil, &policy.ValidationError{Field: fmt.Sprintf("decideBlockCidrs[%d]", i), Msg: err.Error()}
		}
		e.cidrs = append(e.cidrs, p)
	}
	return e, nil
}

// parseDecidePrefix parses a CIDR or bare IP address for DecideBlockCIDRs, mirroring
// policy.parsePrefix: IPv6 zones are rejected and IPv4-mapped IPv6 addresses/prefixes are
// unmapped to plain IPv4 so they match unmapped flows in cloudDecide.
func parseDecidePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if p.Addr().Zone() != "" {
			return netip.Prefix{}, errors.New("zones not allowed")
		}
		if p.Addr().Is4In6() {
			// Store v4-mapped prefixes as plain IPv4 so they match unmapped flows.
			bits := p.Bits() - 96
			if bits < 0 {
				return netip.Prefix{}, errors.New("v4-mapped prefix shorter than /96")
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), bits)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if a.Zone() != "" {
		return netip.Prefix{}, errors.New("zones not allowed")
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// cloudDecide resolves an "ask" verdict with the tenant's cloud-only data. Never returns ask.
func (e *decideEntry) cloudDecide(f policy.Flow) policy.Decision {
	if f.Domain != "" {
		if blocked, _ := e.domains.EvaluateDNS(f.Domain); blocked {
			return policy.Decision{Action: policy.ActionBlock, RuleID: "decide:domain", Layer: policy.LayerCloud, Log: true}
		}
	}
	if ip, err := netip.ParseAddr(f.DstIP); err == nil {
		ip = ip.Unmap()
		for _, p := range e.cidrs {
			if p.Contains(ip) {
				return policy.Decision{Action: policy.ActionBlock, RuleID: "decide:cidr", Layer: policy.LayerCloud, Log: true}
			}
		}
	}
	return policy.Decision{Action: e.def, RuleID: "decide:default", Layer: policy.LayerCloud, Log: true}
}

func (s *Server) decideFor(ctx context.Context, tenantID string) (*decideEntry, error) {
	// The entry records the policy version it was built from, so a policy written through
	// another Control Plane replica is picked up on the next call (ADR-0033). The lock is
	// held across the store reads so that invalidateDecide cannot be overtaken by a compute
	// that read the old policy.
	s.decideMu.Lock()
	defer s.decideMu.Unlock()
	v, err := s.cfg.Store.TenantPolicyVersion(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if e, ok := s.decide[tenantID]; ok && e.version == v {
		return e, nil
	}
	tp, err := s.tenantPolicy(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	e, err := compileDecide(tp)
	if err != nil {
		return nil, err
	}
	e.version = v
	s.decide[tenantID] = e
	return e, nil
}

func (s *Server) invalidateDecide(tenantID string) {
	s.decideMu.Lock()
	delete(s.decide, tenantID)
	s.decideMu.Unlock()
}

// meshInbound turns the tenant mesh rules targeting d (or a routed site d connects, ADR-0053)
// into d's grants (ADR-0034).
func meshInbound(m api.MeshPolicy, d store.Device, sites []store.Site) []policy.MeshGrant {
	var out []policy.MeshGrant
	for _, r := range m.Rules {
		toDevice := meshSelects(r.To, d)
		toSite := false
		for _, ref := range r.To.Sites {
			if st, ok := findSite(sites, ref); ok && st.Mode != api.SiteModeNAT && slices.Contains(st.Connectors, d.ID) {
				toSite = true
				break
			}
		}
		if !toDevice && !toSite {
			continue
		}
		fromDevices := r.From.Devices
		if len(r.From.Sites) > 0 {
			fromDevices = slices.Clone(r.From.Devices)
			for _, ref := range r.From.Sites {
				st, ok := findSite(sites, ref)
				if !ok || st.Mode == api.SiteModeNAT {
					continue
				}
				for _, id := range st.Connectors {
					if !slices.Contains(fromDevices, id) {
						fromDevices = append(fromDevices, id)
					}
				}
			}
		}
		if !r.From.All && len(r.From.Users) == 0 && len(fromDevices) == 0 {
			continue
		}
		g := policy.MeshGrant{
			RuleID:      r.ID,
			FromAll:     r.From.All,
			FromUsers:   r.From.Users,
			FromDevices: fromDevices,
			Protocol:    r.Protocol,
			Ports:       r.Ports,
		}
		if toDevice {
			out = append(out, g)
		}
		if toSite {
			sg := g
			sg.Site = true
			out = append(out, sg)
		}
	}
	return out
}

// needsUserScope reports whether some tenant or forwarding rule is limited to users or groups
// (issue #68, ADR-0060).
func needsUserScope(tp api.TenantPolicy) bool {
	for _, r := range tp.Rules {
		if len(r.Users) > 0 || len(r.Groups) > 0 {
			return true
		}
	}
	return slices.ContainsFunc(tp.Forwarding, func(r policy.ForwardingRule) bool { return len(r.Users) > 0 || len(r.Groups) > 0 })
}

// scopeRules keeps the rules that apply to user u (in groups) and clears their Users and
// Groups, which only the Control Plane evaluates (issue #68).
func scopeRules(rules []policy.Rule, u store.User, groups []string) []policy.Rule {
	out := rules[:0:0]
	for _, r := range rules {
		if !inScope(r.Users, r.Groups, u, groups) {
			continue
		}
		r.Users, r.Groups = nil, nil
		out = append(out, r)
	}
	return out
}
