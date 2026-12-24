package policy

import (
	"cmp"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// CurrentSchemaVersion is the only Snapshot schema version this package accepts.
const CurrentSchemaVersion = 1

// AlgEd25519 is the only Envelope algorithm accepted today.
const AlgEd25519 = "ed25519"

// Decision layers.
const (
	LayerTenant   = "tenant"
	LayerUser     = "user"
	LayerApp      = "app"
	LayerLockdown = "lockdown"
	LayerZTNA     = "ztna"
	LayerDefault  = "default"
	LayerCloud    = "cloud"
	LayerIPS      = "ips" // Suricata alert records from the Edge (ADR-0046)
)

// ListIDCustom is the listID EvaluateDNS returns for DNSPolicy.BlockDomains.
const ListIDCustom = "custom"

// Errors returned by Verify. Compile returns wrapped *ValidationError values.
var (
	ErrBadAlgorithm   = errors.New("policy: unsupported envelope algorithm")
	ErrUnknownKey     = errors.New("policy: unknown signing key")
	ErrBadSignature   = errors.New("policy: invalid snapshot signature")
	ErrSchemaVersion  = errors.New("policy: unsupported schema version")
	ErrMissingSubject = errors.New("policy: snapshot has empty tenantId or deviceId")
)

// ValidationError describes why Compile rejected a Snapshot.
type ValidationError struct {
	Field string // e.g. "firewall.rules[3].match.cidrs[0]"
	Msg   string
}

func (e *ValidationError) Error() string {
	return "policy: invalid " + e.Field + ": " + e.Msg
}

func verr(field, format string, args ...any) error {
	return &ValidationError{Field: field, Msg: fmt.Sprintf(format, args...)}
}

// protocol bits
const (
	protoTCP uint8 = 1 << iota
	protoUDP
	protoICMP
	protoICMPv6
)

// maxLabels bounds the number of labels in a valid DNS name (253 chars => at most 127 labels).
const maxLabels = 128

// maxNameLen is the maximum length of a DNS name without the trailing dot.
const maxNameLen = 253

// Compiled is an immutable, pre-processed Snapshot ready for evaluation. It is safe for
// concurrent use; swap whole values with atomic.Pointer[Compiled] when a new Snapshot arrives.
type Compiled struct {
	version        uint64
	blockResponse  string
	defaultAction  Action
	lockdown       bool
	authAt         time.Time // Snapshot.AuthAt (ADR-0048)
	ipsMode        string    // IPSOff, IPSDetect or IPSPrevent (ADR-0046)
	hasSrcRules    bool      // some rule has SrcCIDRs (ADR-0041)
	tenantRules    []compiledRule
	userRules      []compiledRule // empty when !AllowUserRules
	apps           map[string]compiledApp
	ruleDomains    domainIndex // pattern -> pattern ID, for rule Domains
	hasDomainRules bool

	dnsAllow domainSet // AllowDomains
	dnsBlock domainSet // BlockDomains
	dnsLists domainSet // all blocklists; value = listID

	privateApps []compiledPrivateApp
	appIndex    appIndex // PrivateApp domain pattern -> indexes into privateApps

	web *compiledWeb // ADR-0018; nil when the snapshot has no web policy

	categories  []string                    // ADR-0022
	safeSearch  bool                        // ADR-0025
	redirectDNS bool                        // issue #63
	zone        string                      // issue #62
	records     map[string][]CompiledRecord // issue #62
	forwarders  []CompiledForwarder         // issue #62, longest zone first
	logQueries  bool                        // issue #62
	mesh        []compiledGrant             // ADR-0034
	siteEgress  string                      // ADR-0060
	meshDirect  bool                        // ADR-0034
	userID      string
	forwarding  []compiledForward // ADR-0060, sorted by priority
	addrAllow   map[string]bool   // IDs of tenant allow rules with destination addresses
}

// compiledPrivateApp is a PrivateApp with normalized ports and a precomputed rule ID.
type compiledPrivateApp struct {
	app    PrivateApp // Ports normalized (To >= From); Domains as given
	ruleID string     // "ztna:<id>"
}

// appIndex maps exact and suffix patterns to the PrivateApps that list them, in snapshot order.
type appIndex struct {
	exact  map[string][]int32
	suffix map[string][]int32 // "*.example.com" stored as "example.com"
}

type compiledRule struct {
	id          string
	action      Action
	log         bool
	deviceOnly  bool // has Apps or Networks: skipped in edge mode
	edgeOnly    bool // has SrcCIDRs: skipped in device mode (ADR-0041)
	srcPrefixes []netip.Prefix
	protos      uint8
	apps        []string
	networks    []NetworkType
	prefixes    []netip.Prefix
	ports       []PortRange   // normalized: To >= From
	domainIDs   []int32       // sorted pattern IDs; nil = any domain
	countries   []string      // sorted ISO 3166-1 alpha-2 codes (ADR-0044)
	asns        []uint32      // sorted
	authMaxAge  time.Duration // ADR-0048; 0 = no condition
	stepUpID    string        // StepUpPrefix + id, precomputed so Evaluate does not allocate
}

// geo reports whether the rule has destination country or ASN conditions (ADR-0044).
func (r *compiledRule) geo() bool { return len(r.countries) > 0 || len(r.asns) > 0 }

type compiledApp struct {
	wifi, cellular, roaming Action
	ruleID                  string // "app:<pkg>"
	// userSourced marks an entry that is not listed in FirewallPolicy.TenantApps, i.e. it
	// comes from the user layer. Under Lockdown only tenant entries may allow (or ask);
	// user entries can only block (ADR-0012, review D1). Computed once in Compile.
	userSourced bool
}

// domainIndex assigns IDs to exact and suffix patterns.
type domainIndex struct {
	exact  map[string]int32
	suffix map[string]int32 // "*.example.com" stored as "example.com"
}

// domainSet maps exact and suffix patterns to a value (a list ID, or "" for plain sets).
type domainSet struct {
	exact  map[string]string
	suffix map[string]string
}

// Version returns the Snapshot version this was compiled from.
func (c *Compiled) Version() uint64 { return c.version }

// BlockResponse returns DNSPolicy.BlockResponse, defaulting to "nxdomain".
func (c *Compiled) BlockResponse() string {
	if c.blockResponse == "" {
		return "nxdomain"
	}
	return c.blockResponse
}

var categoryName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// SafeSearch reports whether the device's tenant forces safe search (ADR-0025).
func (c *Compiled) SafeSearch() bool { return c.safeSearch }

// RedirectDNS reports whether plain DNS to other resolvers goes to the Edge resolver
// instead of being blocked (issue #63).
func (c *Compiled) RedirectDNS() bool { return c.redirectDNS }

// AddressAllowRule reports whether id is a tenant allow rule with destination addresses
// (Match.CIDRs): the admin allowed those addresses explicitly. The Edge does not count a web
// flow it allowed as "unknown" when it carries no name (design 2026-12-15).
func (c *Compiled) AddressAllowRule(id string) bool {
	return c != nil && id != "" && c.addrAllow[id]
}

// Categories returns the web categories the device's tenant blocks (ADR-0022).
func (c *Compiled) Categories() []string { return c.categories }

// StepUp reports whether d is a step-up "ask" (ADR-0048): an allow rule whose
// Match.AuthMaxAge is exceeded. It is never resolved by the cloud decide data: enforcement
// points block the flow and prompt the owner to sign in again.
func (d Decision) StepUp() bool {
	return d.Action == ActionAsk && strings.HasPrefix(d.RuleID, StepUpPrefix)
}

// IPSMode returns the tenant's intrusion prevention mode (ADR-0046): IPSOff, IPSDetect or
// IPSPrevent. An empty mode in the snapshot compiles to IPSDetect.
func (c *Compiled) IPSMode() string { return c.ipsMode }

// GeoSets returns the sorted, de-duplicated destination countries and ASNs that the tenant
// and user rules and the forwarding rules use (ADR-0044), so the Edge fetches only that data.
func (c *Compiled) GeoSets() (countries []string, asns []uint32) {
	for _, rules := range [][]compiledRule{c.tenantRules, c.userRules} {
		for i := range rules {
			countries = append(countries, rules[i].countries...)
			asns = append(asns, rules[i].asns...)
		}
	}
	for i := range c.forwarding { // ADR-0060
		countries = append(countries, c.forwarding[i].rule.countries...)
		asns = append(asns, c.forwarding[i].rule.asns...)
	}
	slices.Sort(countries)
	slices.Sort(asns)
	return slices.Compact(countries), slices.Compact(asns)
}

// Compile validates s and builds its evaluation form. s is not retained or modified.
func Compile(s *Snapshot) (*Compiled, error) {
	if s == nil {
		return nil, verr("snapshot", "nil")
	}
	if s.SchemaVersion != CurrentSchemaVersion {
		return nil, verr("schemaVersion", "got %d, want %d", s.SchemaVersion, CurrentSchemaVersion)
	}
	fw := &s.Firewall
	if !validAction(fw.DefaultAction) {
		return nil, verr("firewall.defaultAction", "invalid action %q", fw.DefaultAction)
	}
	ipsMode := s.IPS.Mode
	switch ipsMode {
	case "":
		ipsMode = IPSDetect
	case IPSOff, IPSDetect, IPSPrevent:
	default:
		return nil, verr("ips.mode", "invalid mode %q (off, detect, prevent)", s.IPS.Mode)
	}
	c := &Compiled{
		ipsMode:       ipsMode,
		version:       s.Version,
		defaultAction: fw.DefaultAction,
		lockdown:      fw.Lockdown,
		authAt:        s.AuthAt,
		apps:          make(map[string]compiledApp, len(fw.Apps)),
		ruleDomains:   domainIndex{exact: map[string]int32{}, suffix: map[string]int32{}},
	}

	var tenant, user []compiledRule
	for i := range fw.Rules {
		r := &fw.Rules[i]
		field := fmt.Sprintf("firewall.rules[%d]", i)
		cr, err := c.compileRule(r, field)
		if err != nil {
			return nil, err
		}
		c.hasSrcRules = c.hasSrcRules || cr.edgeOnly
		switch r.Source {
		case SourceTenant:
			tenant = append(tenant, cr)
			if cr.action == ActionAllow && len(cr.prefixes) > 0 {
				if c.addrAllow == nil {
					c.addrAllow = map[string]bool{}
				}
				c.addrAllow[r.ID] = true
			}
		case SourceUser:
			user = append(user, cr)
		default:
			return nil, verr(field+".source", "invalid source %q", r.Source)
		}
	}
	// Stable sort keeps the snapshot order for equal priorities. The priority is read from
	// a side slice to avoid storing it in compiledRule.
	c.tenantRules = sortByPriority(tenant, fw.Rules, SourceTenant)
	if fw.AllowUserRules {
		c.userRules = sortByPriority(user, fw.Rules, SourceUser)
		if fw.Lockdown {
			// Tenant mandates are absolute (ADR-0012, review D1): under Lockdown the user
			// layer can only restrict, so user allow and ask rules are dropped. Filtering
			// happens after sorting because sortByPriority aligns priorities by index.
			c.userRules = slices.DeleteFunc(c.userRules, func(r compiledRule) bool { return r.action != ActionBlock })
		}
	}

	tenantApps := make(map[string]struct{}, len(fw.TenantApps))
	for i, pkg := range fw.TenantApps {
		if pkg == "" {
			return nil, verr(fmt.Sprintf("firewall.tenantApps[%d]", i), "empty package name")
		}
		tenantApps[pkg] = struct{}{}
	}
	for pkg, ap := range fw.Apps {
		field := "firewall.apps[" + pkg + "]"
		if pkg == "" {
			return nil, verr(field, "empty package name")
		}
		for _, a := range []Action{ap.WiFi, ap.Cellular, ap.Roaming} {
			if a != "" && !validAction(a) {
				return nil, verr(field, "invalid action %q", a)
			}
		}
		_, tenant := tenantApps[pkg]
		c.apps[pkg] = compiledApp{wifi: ap.WiFi, cellular: ap.Cellular, roaming: ap.Roaming, ruleID: "app:" + pkg, userSourced: !tenant}
	}

	dns := &s.DNS
	c.redirectDNS = dns.RedirectQueries
	switch dns.BlockResponse {
	case "", "nxdomain", "zero":
		c.blockResponse = dns.BlockResponse
	default:
		return nil, verr("dns.blockResponse", "invalid value %q", dns.BlockResponse)
	}
	if err := compileInternalDNS(c, dns); err != nil {
		return nil, err
	}
	var err error
	if c.dnsAllow, err = buildSet(dns.AllowDomains, "", "dns.allowDomains"); err != nil {
		return nil, err
	}
	if c.dnsBlock, err = buildSet(dns.BlockDomains, ListIDCustom, "dns.blockDomains"); err != nil {
		return nil, err
	}
	total := 0
	for _, bl := range dns.Blocklists {
		total += len(bl.Domains)
	}
	c.dnsLists = domainSet{exact: make(map[string]string, total), suffix: map[string]string{}}
	for i, bl := range dns.Blocklists {
		field := fmt.Sprintf("dns.blocklists[%d]", i)
		if bl.ID == "" {
			return nil, verr(field+".id", "empty")
		}
		for j, d := range bl.Domains {
			if err := c.dnsLists.add(d, bl.ID, fmt.Sprintf("%s.domains[%d]", field, j)); err != nil {
				return nil, err
			}
		}
	}
	if err := c.compilePrivateApps(s.PrivateApps); err != nil {
		return nil, err
	}
	for i, n := range s.Categories {
		if !categoryName.MatchString(n) {
			return nil, verr(fmt.Sprintf("categories[%d]", i), "invalid category name %q", n)
		}
	}
	if len(s.Categories) > 256 {
		return nil, verr("categories", "more than 256 categories")
	}
	c.categories = slices.Clone(s.Categories)
	c.safeSearch = s.SafeSearch
	c.userID = s.UserID
	c.meshDirect = s.MeshDirectLinks
	if err := compileMesh(c, s.MeshInbound); err != nil {
		return nil, err
	}
	c.siteEgress = s.SiteEgress
	if err := c.compileForwarding(s.Forwarding); err != nil {
		return nil, err
	}
	if s.Web.Inspect || s.Web.BlockECH || len(s.Web.Bypass) > 0 || len(s.Web.Rules) > 0 || len(s.Web.Headers) > 0 || len(s.Web.DLP) > 0 || s.Web.Malware != (MalwarePolicy{}) ||
		len(s.Web.CategoryRules) > 0 || s.Web.FailOpenUninspected || len(s.Web.MCP) > 0 {
		w, err := compileWeb(&s.Web)
		if err != nil {
			return nil, err
		}
		c.web = w
	}
	return c, nil
}

// compilePrivateApps validates the ZTNA apps (ADR-0013): non-empty unique IDs, valid domain
// patterns (at least one), valid port ranges. Empty Ports is valid and grants no access.
func (c *Compiled) compilePrivateApps(apps []PrivateApp) error {
	if len(apps) == 0 {
		return nil
	}
	c.privateApps = make([]compiledPrivateApp, 0, len(apps))
	c.appIndex = appIndex{exact: map[string][]int32{}, suffix: map[string][]int32{}}
	seen := make(map[string]struct{}, len(apps))
	for i := range apps {
		a := &apps[i]
		field := fmt.Sprintf("privateApps[%d]", i)
		if a.ID == "" {
			return verr(field+".id", "empty")
		}
		if _, dup := seen[a.ID]; dup {
			return verr(field+".id", "duplicate id %q", a.ID)
		}
		seen[a.ID] = struct{}{}
		if len(a.Domains) == 0 {
			return verr(field+".domains", "empty")
		}
		ca := compiledPrivateApp{app: *a, ruleID: "ztna:" + a.ID}
		ca.app.Domains = slices.Clone(a.Domains)
		var err error
		if ca.app.Ports, err = normalizeAppPorts(a.Ports, field+".ports"); err != nil {
			return err
		}
		if ca.app.UDPPorts, err = normalizeAppPorts(a.UDPPorts, field+".udpPorts"); err != nil {
			return err
		}
		if len(ca.app.UDPPorts) == 0 {
			ca.app.UDPPorts = nil
		}
		idx := int32(len(c.privateApps))
		for j, d := range a.Domains {
			name, wildcard, err := normalizePattern(d)
			if err != nil {
				return verr(fmt.Sprintf("%s.domains[%d]", field, j), "%v", err)
			}
			m := c.appIndex.exact
			if wildcard {
				m = c.appIndex.suffix
			}
			if l := m[name]; len(l) == 0 || l[len(l)-1] != idx {
				m[name] = append(l, idx)
			}
		}
		c.privateApps = append(c.privateApps, ca)
	}
	return nil
}

// normalizeAppPorts copies ranges with To defaulted to From and rejects To < From.
func normalizeAppPorts(in []PortRange, field string) ([]PortRange, error) {
	out := make([]PortRange, 0, len(in))
	for j, pr := range in {
		to := pr.To
		if to == 0 {
			to = pr.From
		}
		if to < pr.From {
			return nil, verr(fmt.Sprintf("%s[%d]", field, j), "to %d < from %d", to, pr.From)
		}
		out = append(out, PortRange{From: pr.From, To: to})
	}
	return out, nil
}

func sortByPriority(rules []compiledRule, src []Rule, source RuleSource) []compiledRule {
	if len(rules) == 0 {
		return nil
	}
	prio := make([]int, 0, len(rules))
	for i := range src {
		if src[i].Source == source {
			prio = append(prio, src[i].Priority)
		}
	}
	idx := make([]int, len(rules))
	for i := range idx {
		idx[i] = i
	}
	slices.SortStableFunc(idx, func(a, b int) int { return cmp.Compare(prio[a], prio[b]) })
	out := make([]compiledRule, len(rules))
	for i, j := range idx {
		out[i] = rules[j]
	}
	return out
}

func (c *Compiled) compileRule(r *Rule, field string) (compiledRule, error) {
	if r.ID == "" {
		return compiledRule{}, verr(field+".id", "empty")
	}
	if !validAction(r.Action) {
		return compiledRule{}, verr(field+".action", "invalid action %q", r.Action)
	}
	m := &r.Match
	cr := compiledRule{
		id:         r.ID,
		action:     r.Action,
		log:        r.Log,
		deviceOnly: len(m.Apps) > 0 || len(m.Networks) > 0,
	}
	for i, a := range m.Apps {
		if a == "" {
			return compiledRule{}, verr(fmt.Sprintf("%s.match.apps[%d]", field, i), "empty")
		}
	}
	cr.apps = slices.Clone(m.Apps)
	for i, n := range m.Networks {
		switch n {
		case NetworkWiFi, NetworkCellular, NetworkRoaming, NetworkEthernet, NetworkUnknown:
		default:
			return compiledRule{}, verr(fmt.Sprintf("%s.match.networks[%d]", field, i), "invalid network %q", n)
		}
	}
	cr.networks = slices.Clone(m.Networks)
	for i, p := range m.Protocols {
		switch strings.ToLower(p) {
		case "tcp":
			cr.protos |= protoTCP
		case "udp":
			cr.protos |= protoUDP
		case "icmp": // matches ICMPv4 and ICMPv6
			cr.protos |= protoICMP | protoICMPv6
		case "icmpv6":
			cr.protos |= protoICMPv6
		default:
			return compiledRule{}, verr(fmt.Sprintf("%s.match.protocols[%d]", field, i), "invalid protocol %q", p)
		}
	}
	for i, s := range m.CIDRs {
		p, err := parsePrefix(s)
		if err != nil {
			return compiledRule{}, verr(fmt.Sprintf("%s.match.cidrs[%d]", field, i), "%v", err)
		}
		cr.prefixes = append(cr.prefixes, p)
	}
	for i, s := range m.SrcCIDRs {
		p, err := parsePrefix(s)
		if err != nil {
			return compiledRule{}, verr(fmt.Sprintf("%s.match.srcCidrs[%d]", field, i), "%v", err)
		}
		cr.srcPrefixes = append(cr.srcPrefixes, p)
	}
	cr.edgeOnly = len(cr.srcPrefixes) > 0
	if cr.edgeOnly && cr.deviceOnly {
		return compiledRule{}, verr(field+".match.srcCidrs", "cannot be combined with apps or networks")
	}
	for i, pr := range m.Ports {
		to := pr.To
		if to == 0 {
			to = pr.From
		}
		if to < pr.From {
			return compiledRule{}, verr(fmt.Sprintf("%s.match.ports[%d]", field, i), "to %d < from %d", to, pr.From)
		}
		cr.ports = append(cr.ports, PortRange{From: pr.From, To: to})
	}
	for i, d := range m.Domains {
		name, wildcard, err := normalizePattern(d)
		if err != nil {
			return compiledRule{}, verr(fmt.Sprintf("%s.match.domains[%d]", field, i), "%v", err)
		}
		cr.domainIDs = append(cr.domainIDs, c.ruleDomains.id(name, wildcard))
	}
	if len(cr.domainIDs) > 0 {
		slices.Sort(cr.domainIDs)
		cr.domainIDs = slices.Compact(cr.domainIDs)
		c.hasDomainRules = true
	}
	if len(m.Countries) > maxRuleCountries {
		return compiledRule{}, verr(field+".match.countries", "more than %d countries", maxRuleCountries)
	}
	for i, cc := range m.Countries {
		if !countryCode.MatchString(cc) {
			return compiledRule{}, verr(fmt.Sprintf("%s.match.countries[%d]", field, i), "invalid country code %q (ISO 3166-1 alpha-2, upper case)", cc)
		}
	}
	if len(m.Countries) > 0 {
		cr.countries = slices.Clone(m.Countries)
		slices.Sort(cr.countries)
		cr.countries = slices.Compact(cr.countries)
	}
	if len(m.ASNs) > maxRuleASNs {
		return compiledRule{}, verr(field+".match.asns", "more than %d ASNs", maxRuleASNs)
	}
	for i, a := range m.ASNs {
		if a == 0 {
			return compiledRule{}, verr(fmt.Sprintf("%s.match.asns[%d]", field, i), "ASN 0 is reserved")
		}
	}
	if len(m.ASNs) > 0 {
		cr.asns = slices.Clone(m.ASNs)
		slices.Sort(cr.asns)
		cr.asns = slices.Compact(cr.asns)
	}
	if m.AuthMaxAge != 0 {
		if m.AuthMaxAge < minAuthMaxAge || m.AuthMaxAge > maxAuthMaxAge {
			return compiledRule{}, verr(field+".match.authMaxAge", "must be between %d and %d seconds", minAuthMaxAge, maxAuthMaxAge)
		}
		if r.Action != ActionAllow {
			return compiledRule{}, verr(field+".match.authMaxAge", "only allowed on allow rules")
		}
		cr.authMaxAge = time.Duration(m.AuthMaxAge) * time.Second
		cr.stepUpID = StepUpPrefix + r.ID
	}
	return cr, nil
}

// Bounds of Match.AuthMaxAge in seconds (ADR-0048): 5 minutes to 30 days.
const (
	minAuthMaxAge = 300
	maxAuthMaxAge = 30 * 24 * 3600
)

// Limits and syntax of the destination country and ASN conditions (ADR-0044).
const (
	maxRuleCountries = 300
	maxRuleASNs      = 1000
)

var countryCode = regexp.MustCompile(`^[A-Z]{2}$`)

func (ix *domainIndex) id(name string, wildcard bool) int32 {
	m := ix.exact
	if wildcard {
		m = ix.suffix
	}
	if id, ok := m[name]; ok {
		return id
	}
	id := int32(len(ix.exact) + len(ix.suffix))
	m[name] = id
	return id
}

func buildSet(domains []string, value, field string) (domainSet, error) {
	s := domainSet{exact: make(map[string]string, len(domains)), suffix: map[string]string{}}
	for i, d := range domains {
		if err := s.add(d, value, fmt.Sprintf("%s[%d]", field, i)); err != nil {
			return domainSet{}, err
		}
	}
	return s, nil
}

// add inserts a pattern; the first value inserted for a pattern wins.
func (s *domainSet) add(pattern, value, field string) error {
	name, wildcard, err := normalizePattern(pattern)
	if err != nil {
		return verr(field, "%v", err)
	}
	m := s.exact
	if wildcard {
		m = s.suffix
	}
	if _, ok := m[name]; !ok {
		m[name] = value
	}
	return nil
}

func validAction(a Action) bool {
	return a == ActionAllow || a == ActionBlock || a == ActionAsk
}

func parsePrefix(s string) (netip.Prefix, error) {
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

// normalizePattern lowercases a domain pattern, strips one trailing dot, splits off a leading
// "*." and validates the remaining name.
func normalizePattern(p string) (name string, wildcard bool, err error) {
	p = strings.ToLower(strings.TrimSuffix(p, "."))
	if rest, ok := strings.CutPrefix(p, "*."); ok {
		p, wildcard = rest, true
	}
	if err := validName(p); err != nil {
		return "", false, err
	}
	return p, wildcard, nil
}

// validName checks a lowercase name without trailing dot: 1..253 chars, labels of 1..63
// chars from [a-z0-9_-], no label starting or ending with '-'.
func validName(s string) error {
	if s == "" {
		return errors.New("empty domain")
	}
	if len(s) > maxNameLen {
		return errors.New("domain longer than 253 characters")
	}
	label := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			if label == 0 {
				return fmt.Errorf("empty label in %q", s)
			}
			if s[i-1] == '-' || s[i-label] == '-' {
				return fmt.Errorf("label starts or ends with '-' in %q", s)
			}
			label = 0
			continue
		}
		ch := s[i]
		if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' && ch != '_' {
			return fmt.Errorf("invalid character %q in %q", ch, s)
		}
		label++
		if label > 63 {
			return fmt.Errorf("label longer than 63 characters in %q", s)
		}
	}
	return nil
}

// nameBuf holds a normalized query name on the stack.
type nameBuf struct {
	b [maxNameLen]byte
	n int
}

// load lowercases s into the buffer and strips one trailing dot. It reports false when s
// cannot be a valid name (empty or too long).
func (nb *nameBuf) load(s string) bool {
	if len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	if s == "" || len(s) > maxNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		nb.b[i] = ch
	}
	nb.n = len(s)
	return true
}

// lookup returns the value for the most specific pattern matching the name: exact match on
// the full name first, then suffix patterns from the longest to the shortest.
func (s *domainSet) lookup(nb *nameBuf) (string, bool) {
	name := nb.b[:nb.n]
	if v, ok := s.exact[string(name)]; ok {
		return v, true
	}
	if len(s.suffix) == 0 {
		return "", false
	}
	for i := 0; i < len(name); i++ {
		if i == 0 || name[i-1] == '.' {
			if v, ok := s.suffix[string(name[i:])]; ok {
				return v, true
			}
		}
	}
	return "", false
}

// DNSAllows reports whether name is in the tenant's DNS AllowDomains, which override every
// block, web categories included.
func (c *Compiled) DNSAllows(name string) bool {
	var nb nameBuf
	if !nb.load(name) {
		return false
	}
	_, ok := c.dnsAllow.lookup(&nb)
	return ok
}

// EvaluateDNS reports whether a DNS query for name is blocked and by which list. AllowDomains
// override everything, then BlockDomains (listID "custom"), then the blocklists in order.
// name may be mixed case and may carry a trailing dot.
func (c *Compiled) EvaluateDNS(name string) (blocked bool, listID string) {
	var nb nameBuf
	if !nb.load(name) {
		return false, ""
	}
	if _, ok := c.dnsAllow.lookup(&nb); ok {
		return false, ""
	}
	if id, ok := c.dnsBlock.lookup(&nb); ok {
		return true, id
	}
	if id, ok := c.dnsLists.lookup(&nb); ok {
		return true, id
	}
	return false, ""
}

// flowCtx is the per-flow precomputed state used by rule matching.
type flowCtx struct {
	f        *Flow
	proto    uint8
	ip       netip.Addr // invalid when DstIP is empty or unparsable
	src      netip.Addr // invalid when SrcIP is empty or unparsable
	nDomains int
	domains  [maxLabels]int32 // pattern IDs matched by f.Domain, unsorted
}

func flowProto(p string) uint8 {
	switch {
	case strings.EqualFold(p, "tcp"):
		return protoTCP
	case strings.EqualFold(p, "udp"):
		return protoUDP
	case strings.EqualFold(p, "icmp"):
		return protoICMP
	case strings.EqualFold(p, "icmpv6"):
		return protoICMPv6
	}
	return 0
}

// Evaluate returns the verdict for a new flow. Precedence: tenant rules, then user rules (if
// the snapshot allows them), then the per-app policy for the flow's network (roaming falls
// back to cellular), then lockdown, then the ZTNA private apps (TCP or UDP flows with a Domain
// whose name and port match an entitled app: allow, RuleID "ztna:<id>"), then the default action.
// First match wins in each rule layer. In edgeMode, rules with Apps or Networks are skipped,
// as are the app and lockdown layers; the ZTNA layer applies in both modes. Evaluate does
// not allocate.
func (c *Compiled) Evaluate(f Flow, edgeMode bool) Decision {
	fc := flowCtx{f: &f, proto: flowProto(f.Protocol)}
	if f.DstIP != "" {
		if ip, err := netip.ParseAddr(f.DstIP); err == nil {
			fc.ip = ip.Unmap()
		}
	}
	if f.SrcIP != "" && edgeMode && c.hasSrcRules {
		if ip, err := netip.ParseAddr(f.SrcIP); err == nil {
			fc.src = ip.Unmap()
		}
	}
	if c.hasDomainRules && f.Domain != "" {
		c.matchDomains(&fc)
	}

	if d, ok := c.matchRules(c.tenantRules, &fc, edgeMode, LayerTenant); ok {
		return d
	}
	if d, ok := c.matchRules(c.userRules, &fc, edgeMode, LayerUser); ok {
		return d
	}
	if !edgeMode {
		if app, ok := c.apps[f.App]; ok && f.App != "" {
			var a Action
			switch f.Network {
			case NetworkWiFi:
				a = app.wifi
			case NetworkCellular:
				a = app.cellular
			case NetworkRoaming:
				a = app.roaming
				if a == "" {
					a = app.cellular
				}
			}
			if c.lockdown && app.userSourced && a != ActionBlock {
				a = "" // a user per-app allow/ask does not count under Lockdown
			}
			if a != "" {
				return Decision{Action: a, RuleID: app.ruleID, Layer: LayerApp}
			}
		}
		if c.lockdown {
			return Decision{Action: ActionBlock, RuleID: LayerLockdown, Layer: LayerLockdown}
		}
	}
	// ZTNA layer (ADR-0013, ADR-0049): an entitled private app, by name and TCP or UDP port.
	if len(c.privateApps) > 0 && (fc.proto == protoTCP || fc.proto == protoUDP) && f.Domain != "" {
		if i, ok := c.privateAppIndex(f.Domain, f.DstPort, portCheckFor(fc.proto)); ok {
			return Decision{Action: ActionAllow, RuleID: c.privateApps[i].ruleID, Layer: LayerZTNA}
		}
	}
	return Decision{Action: c.defaultAction, Layer: LayerDefault}
}

// PrivateApp returns the private app whose Domains match name (Match.Domains semantics:
// exact, or "*.x" for x and every name below it; case-insensitive; one trailing dot
// ignored). The exact pattern wins over suffixes, the longest suffix over shorter ones, and
// the first app in snapshot order among apps listing the same pattern. The returned value
// shares its slices with c and must not be modified.
func (c *Compiled) PrivateApp(name string) (PrivateApp, bool) {
	if i, ok := c.privateAppIndex(name, 0, portAny); ok {
		return c.privateApps[i].app, true
	}
	return PrivateApp{}, false
}

// HasPrivateApps reports whether the snapshot entitles its device to any private app.
func (c *Compiled) HasPrivateApps() bool { return len(c.privateApps) > 0 }

// PrivateAppAccess is PrivateApp restricted to apps that also list port in Ports: the most
// specific matching pattern whose apps include one with the port wins. An app with empty
// Ports never grants access. The returned value must not be modified.
func (c *Compiled) PrivateAppAccess(name string, port uint16) (PrivateApp, bool) {
	if i, ok := c.privateAppIndex(name, port, portTCP); ok {
		return c.privateApps[i].app, true
	}
	return PrivateApp{}, false
}

// PrivateAppAccessUDP is PrivateAppAccess for UDP: the app must list port in UDPPorts
// (ADR-0049). The returned value must not be modified.
func (c *Compiled) PrivateAppAccessUDP(name string, port uint16) (PrivateApp, bool) {
	if i, ok := c.privateAppIndex(name, port, portUDP); ok {
		return c.privateApps[i].app, true
	}
	return PrivateApp{}, false
}

// portCheck selects which port list of a private app privateAppIndex checks.
type portCheck uint8

const (
	portAny portCheck = iota // name match only
	portTCP                  // PrivateApp.Ports
	portUDP                  // PrivateApp.UDPPorts
)

func portCheckFor(proto uint8) portCheck {
	if proto == protoUDP {
		return portUDP
	}
	return portTCP
}

// privateAppIndex finds the app for name (and port, if checkPort). It does not allocate.
func (c *Compiled) privateAppIndex(name string, port uint16, check portCheck) (int32, bool) {
	if len(c.privateApps) == 0 {
		return 0, false
	}
	var nb nameBuf
	if !nb.load(name) {
		return 0, false
	}
	n := nb.b[:nb.n]
	if i, ok := c.pickApp(c.appIndex.exact[string(n)], port, check); ok {
		return i, true
	}
	if len(c.appIndex.suffix) == 0 {
		return 0, false
	}
	for i := 0; i < len(n); i++ {
		if i == 0 || n[i-1] == '.' {
			if j, ok := c.pickApp(c.appIndex.suffix[string(n[i:])], port, check); ok {
				return j, true
			}
		}
	}
	return 0, false
}

func (c *Compiled) pickApp(cands []int32, port uint16, check portCheck) (int32, bool) {
	for _, i := range cands {
		ports := c.privateApps[i].app.Ports
		switch check {
		case portAny:
			return i, true
		case portUDP:
			ports = c.privateApps[i].app.UDPPorts
		}
		for _, p := range ports {
			if port >= p.From && port <= p.To {
				return i, true
			}
		}
	}
	return 0, false
}

// matchDomains fills fc.domains with the IDs of every rule pattern that matches f.Domain.
func (c *Compiled) matchDomains(fc *flowCtx) {
	var nb nameBuf
	if !nb.load(fc.f.Domain) {
		return
	}
	name := nb.b[:nb.n]
	if id, ok := c.ruleDomains.exact[string(name)]; ok {
		fc.domains[fc.nDomains] = id
		fc.nDomains++
	}
	if len(c.ruleDomains.suffix) == 0 {
		return
	}
	for i := 0; i < len(name) && fc.nDomains < maxLabels; i++ {
		if i == 0 || name[i-1] == '.' {
			if id, ok := c.ruleDomains.suffix[string(name[i:])]; ok {
				fc.domains[fc.nDomains] = id
				fc.nDomains++
			}
		}
	}
}

func (c *Compiled) matchRules(rules []compiledRule, fc *flowCtx, edgeMode bool, layer string) (Decision, bool) {
	for i := range rules {
		r := &rules[i]
		if (edgeMode && r.deviceOnly) || (!edgeMode && r.edgeOnly) {
			continue
		}
		if r.matches(fc) {
			if r.geo() && !fc.f.GeoKnown {
				// Destination country and ASN data live on the Edge and the Control Plane
				// (ADR-0044): the device asks the Control Plane, which knows them.
				return Decision{Action: ActionAsk, RuleID: r.id, Layer: layer, Log: r.log}, true
			}
			if r.authMaxAge > 0 && !c.authFresh(fc.f.Now, r.authMaxAge) {
				// The owner must sign in again at the identity provider (ADR-0048).
				return Decision{Action: ActionAsk, RuleID: r.stepUpID, Layer: layer, Log: true}, true
			}
			return Decision{Action: r.action, RuleID: r.id, Layer: layer, Log: r.log}, true
		}
	}
	return Decision{}, false
}

// authFresh reports whether the owner's last sign-in (Snapshot.AuthAt) is at most maxAge
// before now (zero now: the current time). An unknown sign-in time is never fresh.
func (c *Compiled) authFresh(now time.Time, maxAge time.Duration) bool {
	if c.authAt.IsZero() {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	return now.Sub(c.authAt) <= maxAge
}

func (r *compiledRule) matches(fc *flowCtx) bool {
	f := fc.f
	if r.protos != 0 && r.protos&fc.proto == 0 {
		return false
	}
	if len(r.ports) > 0 {
		if fc.proto != protoTCP && fc.proto != protoUDP {
			return false
		}
		ok := false
		for _, p := range r.ports {
			if f.DstPort >= p.From && f.DstPort <= p.To {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(r.prefixes) > 0 {
		if !fc.ip.IsValid() {
			return false
		}
		ok := false
		for _, p := range r.prefixes {
			if p.Contains(fc.ip) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(r.srcPrefixes) > 0 {
		if !fc.src.IsValid() {
			return false
		}
		ok := false
		for _, p := range r.srcPrefixes {
			if p.Contains(fc.src) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(r.apps) > 0 && (f.App == "" || !slices.Contains(r.apps, f.App)) {
		return false
	}
	if len(r.networks) > 0 && (f.Network == "" || !slices.Contains(r.networks, f.Network)) {
		return false
	}
	if len(r.domainIDs) > 0 {
		ok := false
		for _, id := range fc.domains[:fc.nDomains] {
			if _, found := slices.BinarySearch(r.domainIDs, id); found {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	// Country and ASN conditions (ADR-0044) are checked last. Without geo data (GeoKnown
	// false) the other conditions decide whether the rule applies, and matchRules turns the
	// match into "ask".
	if r.geo() && f.GeoKnown {
		if len(r.countries) > 0 {
			if _, found := slices.BinarySearch(r.countries, f.DstCountry); f.DstCountry == "" || !found {
				return false
			}
		}
		if len(r.asns) > 0 {
			if _, found := slices.BinarySearch(r.asns, f.DstASN); f.DstASN == 0 || !found {
				return false
			}
		}
	}
	return true
}

// Sign validates s, marshals it and signs the JSON bytes with priv.
func Sign(s *Snapshot, keyID string, priv ed25519.PrivateKey) (*Envelope, error) {
	if keyID == "" {
		return nil, errors.New("policy: empty key ID")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("policy: invalid ed25519 private key")
	}
	if _, err := Compile(s); err != nil {
		return nil, err
	}
	if s.TenantID == "" || s.DeviceID == "" {
		return nil, ErrMissingSubject
	}
	payload, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("policy: marshal snapshot: %w", err)
	}
	return &Envelope{
		KeyID:     keyID,
		Algorithm: AlgEd25519,
		Payload:   payload,
		Signature: ed25519.Sign(priv, payload),
	}, nil
}

// Verify checks the envelope signature over the exact Payload bytes and only then decodes the
// Snapshot. An expired snapshot is not an error; use Snapshot.Stale. The returned Snapshot is
// not compiled; call Compile before use.
func Verify(e *Envelope, pub map[string]ed25519.PublicKey) (*Snapshot, error) {
	if e == nil {
		return nil, errors.New("policy: nil envelope")
	}
	if e.Algorithm != AlgEd25519 {
		return nil, fmt.Errorf("%w: %q", ErrBadAlgorithm, e.Algorithm)
	}
	key, ok := pub[e.KeyID]
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKey, e.KeyID)
	}
	if len(e.Signature) != ed25519.SignatureSize || !ed25519.Verify(key, e.Payload, e.Signature) {
		return nil, ErrBadSignature
	}
	var s Snapshot
	if err := json.Unmarshal(e.Payload, &s); err != nil {
		return nil, fmt.Errorf("policy: decode snapshot: %w", err)
	}
	if s.SchemaVersion != CurrentSchemaVersion {
		return nil, fmt.Errorf("%w: %d", ErrSchemaVersion, s.SchemaVersion)
	}
	if s.TenantID == "" || s.DeviceID == "" {
		return nil, ErrMissingSubject
	}
	return &s, nil
}

// Stale reports whether the snapshot has expired at now. A zero ExpiresAt counts as stale.
// A stale snapshot is still enforced; the device only reports it.
func (s *Snapshot) Stale(now time.Time) bool {
	return s.ExpiresAt.IsZero() || !now.Before(s.ExpiresAt)
}
