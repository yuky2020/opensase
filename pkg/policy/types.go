// Package policy defines the Policy Snapshot: the signed, versioned, compiled policy that the
// Control Plane distributes to Clients and Edges. The same evaluator runs on
// the device and on the Edge (see ADR-0012).
//
// CONTRACT FILE: types and function signatures here are shared by the client core, the
// Control Plane and the Edge. Change them only together with all three.
package policy

import "time"

// Action is a verdict for a flow or DNS query.
type Action string

// Actions.
const (
	ActionAllow Action = "allow"
	ActionBlock Action = "block"
	// ActionAsk defers the decision to the Control Plane decision API (POST /v1/decide).
	// It is never returned by the decision API itself.
	ActionAsk Action = "ask"
	// ActionReadOnly is read-only browsing on the inspected path (ADR-0057): only GET, HEAD and
	// OPTIONS without a body, no WebSocket, no file downloads. Web rules and category rules only.
	// It is not browser isolation: page code still runs on the device.
	ActionReadOnly Action = "readonly"
	// ActionIsolate is remote browser isolation (ADR-0059): a top-level navigation opens the
	// site in a disposable remote Chromium shown to the user as video. Web rules and category
	// rules only; needs web.inspect. The Control Plane accepts it only while an isolation node
	// is enrolled.
	ActionIsolate Action = "isolate"
)

// NetworkType is the kind of network the device is currently using.
type NetworkType string

// Network types.
const (
	NetworkWiFi     NetworkType = "wifi"
	NetworkCellular NetworkType = "cellular"
	NetworkRoaming  NetworkType = "roaming"
	NetworkEthernet NetworkType = "ethernet"
	NetworkUnknown  NetworkType = "unknown"
)

// RuleSource says which policy layer a rule belongs to. Precedence: tenant > user.
type RuleSource string

// Rule sources.
const (
	SourceTenant RuleSource = "tenant"
	SourceUser   RuleSource = "user"
)

// Snapshot is the compiled policy for one device (tenant layer + that user's layer).
type Snapshot struct {
	SchemaVersion int       `json:"schemaVersion"` // currently 1
	Version       uint64    `json:"version"`       // strictly increasing per device
	TenantID      string    `json:"tenantId"`
	UserID        string    `json:"userId"`
	DeviceID      string    `json:"deviceId"`
	IssuedAt      time.Time `json:"issuedAt"`
	ExpiresAt     time.Time `json:"expiresAt"` // device keeps enforcing after expiry but reports "stale"

	Firewall FirewallPolicy `json:"firewall"`
	DNS      DNSPolicy      `json:"dns"`
	// PrivateApps are the ZTNA apps this user is entitled to (ADR-0013). The Control Plane
	// includes only entitled apps, so presence here IS the access grant.
	PrivateApps []PrivateApp `json:"privateApps,omitempty"`
	// Web is the tenant's web inspection policy (ADR-0018). Only the Edge enforces it;
	// devices validate it and otherwise ignore it.
	Web WebPolicy `json:"web,omitzero"`
	// IPS is the tenant's intrusion prevention mode on the Edge (ADR-0046). Only the Edge
	// enforces it; devices validate it and otherwise ignore it.
	IPS IPSPolicy `json:"ips,omitzero"`
	// Categories are the web categories the tenant blocks (ADR-0022), by name in the
	// category list loaded by the Control Plane. The Edge enforces them on DNS and on the
	// hostname of every flow.
	Categories []string `json:"categories,omitempty"`
	// SafeSearch forces the safe modes of search engines and video sites (ADR-0025), enforced
	// by the Edge resolver, on flow hostnames and on the inspected path.
	SafeSearch bool `json:"safeSearch,omitempty"`
	// MeshInbound lists who may open flows to this device's tunnel addresses (ADR-0034).
	// Empty: no device-to-device traffic to it. The Edge checks it on the Edge path; the
	// device checks it on direct links.
	MeshInbound []MeshGrant `json:"meshInbound,omitempty"`
	// MeshDirectLinks reports whether direct device-to-device links are allowed for this
	// device (ADR-0034); the receiving device still enforces MeshInbound.
	MeshDirectLinks bool `json:"meshDirectLinks,omitempty"`
	// PostureFailing lists the tenant posture checks this device failed in its last report
	// (ADR-0035), so the app can show what to fix. When it is not empty and the tenant
	// restricts failing devices, the snapshot is the restricted one: Firewall allows only
	// DNS, the Control Plane and the remediation domains.
	PostureFailing []string `json:"postureFailing,omitempty"`
	// AuthAt is the time of the device owner's last identity provider sign-in (OIDC
	// auth_time or SAML AuthnInstant), zero when unknown (ADR-0048). Rules with
	// Match.AuthMaxAge compare against it.
	AuthAt time.Time `json:"authAt,omitzero"`
	// Forwarding chooses where allowed flows to public destinations leave the network
	// (ADR-0060). Only the Edge applies it; devices validate it and otherwise ignore it.
	Forwarding []ForwardingRule `json:"forwarding,omitempty"`
	// SiteEgress is the ID of the site whose internet line this device opens to forwarding
	// rules: it is the site's active connector and the site sets Egress (ADR-0060). Empty:
	// neither the Edge nor the device lets forwarded traffic out here.
	SiteEgress string `json:"siteEgress,omitempty"`
}

// ForwardingRule sends the matching flows out through Via (ADR-0060). The first match by
// Priority wins, as for Rule; without a match a flow leaves from the Edge. It never changes
// whether a flow is allowed.
type ForwardingRule struct {
	ID          string `json:"id"`
	Priority    int    `json:"priority"`
	Description string `json:"description,omitempty"`
	// Match supports Domains, Ports and Protocols; CIDRs, Countries, ASNs and SrcCIDRs only
	// with a site target, because a Connector receives a name, not a packet.
	Match Match `json:"match"`
	// Users, Groups and Posture limit the rule like those of Rule: resolved by the Control
	// Plane and cleared in snapshots.
	Users   []string         `json:"users,omitempty"`
	Groups  []string         `json:"groups,omitempty"`
	Posture PostureCondition `json:"posture,omitempty"`
	Via     ForwardingTarget `json:"via"`
	// Fallback applies when Via is not reachable: ForwardingFallbackBlock (also "") or
	// ForwardingFallbackEdge.
	Fallback string `json:"fallback,omitempty"`
}

// ForwardingTarget is the exit of a ForwardingRule.
type ForwardingTarget struct {
	Kind           string `json:"kind"`                     // ForwardingEdge, ForwardingConnector or ForwardingSite
	ConnectorGroup string `json:"connectorGroup,omitempty"` // ForwardingConnector: any live connector of the group
	Site           string `json:"site,omitempty"`           // ForwardingSite: site ID; the site must set Egress
}

// Forwarding targets and fallbacks (ADR-0060).
const (
	ForwardingEdge          = "edge"
	ForwardingConnector     = "connector"
	ForwardingSite          = "site"
	ForwardingFallbackBlock = "block"
	ForwardingFallbackEdge  = "edge"
)

// IPSPolicy selects the Suricata mode for the tenant's forwarded tunnel traffic (ADR-0046):
// IPSOff, IPSDetect (alerts only, fail-open NFQUEUE; also "", the default) or IPSPrevent (inline,
// NFQUEUE). Alerts are flow records with Decision.Layer "ips" and RuleID "ips:<sid>".
type IPSPolicy struct {
	Mode string `json:"mode,omitempty"`
}

// IPS modes (ADR-0046).
const (
	IPSOff     = "off"
	IPSDetect  = "detect"
	IPSPrevent = "prevent"
)

// MeshGrant allows flows from matching devices of the same tenant (ADR-0034).
type MeshGrant struct {
	RuleID string `json:"ruleId"`
	// Site marks a grant for the hosts in this device's routes (a site connector, ADR-0053)
	// instead of its tunnel addresses. MeshAllows ignores site grants; SiteAllows uses only them.
	Site        bool        `json:"site,omitempty"`
	FromAll     bool        `json:"fromAll,omitempty"`
	FromUsers   []string    `json:"fromUsers,omitempty"`
	FromDevices []string    `json:"fromDevices,omitempty"`
	Protocol    string      `json:"protocol,omitempty"` // "tcp", "udp", "icmp", "icmpv6"; "" any
	Ports       []PortRange `json:"ports,omitempty"`    // empty: any port
}

// WebPolicy decrypts and controls the HTTPS (and plain HTTP) traffic of the tenant's devices
// at the Edge (ADR-0018). It is tenant-only: user rules cannot change it.
type WebPolicy struct {
	// Inspect turns TLS interception on. Without it Rules and Headers apply to plain HTTP
	// only, and HTTPS is controlled by hostname alone (ADR-0017).
	Inspect bool `json:"inspect,omitempty"`
	// BlockECH removes ECH configurations from DNS HTTPS/SVCB answers at the Edge resolver (ADR-0030), so clients send the real server name in the clear.
	BlockECH bool `json:"blockECH,omitempty"`
	// Bypass lists domains whose TLS is never decrypted: certificate-pinned apps, banking,
	// health. Same syntax as Match.Domains.
	Bypass []string `json:"bypass,omitempty"`
	// Rules are matched in order on each request; the first match decides. No match allows.
	Rules []WebRule `json:"rules,omitempty"`
	// Headers are set on every request to a matching host, replacing any value the client
	// sent (for example a header that limits a SaaS login to the company's own tenant).
	Headers []WebHeader `json:"headers,omitempty"`
	// DLP rules scan request bodies on the inspected path (ADR-0019), after Rules allowed
	// the request.
	DLP []DLPRule `json:"dlp,omitempty"`
	// Malware scans uploads and file downloads on the inspected path (ADR-0020).
	Malware MalwarePolicy `json:"malware,omitzero"`
	// CategoryRules give web categories (ADR-0022) an outcome on the inspected path other than
	// block (Snapshot.Categories still blocks): readonly. URL rules win over them. The names
	// "unknown" and "newly-registered" are reserved and not accepted yet. Requires Inspect.
	CategoryRules []CategoryRule `json:"categoryRules,omitempty"`
	// FailOpenUninspected lets a host whose outcome needs inspection (readonly) through,
	// unrestricted and logged, when the Edge cannot inspect it (bypassed, no server name, UDP,
	// a port other than 80/443). Default false: such flows are blocked.
	FailOpenUninspected bool `json:"failOpenUninspected,omitempty"`
	// MCP controls the tools that AI agents call on MCP servers (ADR-0069), after every other
	// check on the request: it can only restrict. The first entry that matches the host and
	// path of a request decides. Requires Inspect.
	MCP []MCPServer `json:"mcp,omitempty"`
	// Isolation sets what users can take out of isolated sites (ADR-0073).
	Isolation IsolationPolicy `json:"isolation,omitzero"`
}

// Values of IsolationPolicy.Downloads.
const (
	IsolationDownloadsOff      = "off"
	IsolationDownloadsSafeCopy = "safe-copy"
)

// IsolationPolicy applies to all isolated sites of the tenant.
type IsolationPolicy struct {
	// Downloads is IsolationDownloadsOff (default) or IsolationDownloadsSafeCopy: the user can
	// get a PDF that the Edge rebuilds from pictures of the pages, never the original file.
	// Safe copies require Inspect. An older Edge ignores the field and delivers nothing.
	Downloads string `json:"downloads,omitempty"`
}

// MCP server modes (ADR-0069).
const (
	MCPLog     = "log"     // record what enforce would do, change nothing
	MCPEnforce = "enforce" // refuse blocked and unreadable calls
)

// MCPServer is a remote Model Context Protocol server and the rules for its tools.
type MCPServer struct {
	ID      string   `json:"id"`
	Domains []string `json:"domains"` // same syntax as Match.Domains; at least one
	// PathPrefixes match like WebRule.PathPrefixes. Empty matches every path.
	PathPrefixes []string `json:"pathPrefixes,omitempty"`
	Mode         string   `json:"mode,omitempty"`    // MCPLog (default) or MCPEnforce
	Default      Action   `json:"default,omitempty"` // tools without a rule: block (default) or allow
	// Tools are matched in order; the first match decides.
	Tools []MCPToolRule `json:"tools,omitempty"`
}

// MCPToolRule allows or blocks tools by name.
type MCPToolRule struct {
	ID     string   `json:"id"`
	Names  []string `json:"names"`  // exact and case-sensitive, or a prefix followed by "*"
	Action Action   `json:"action"` // allow or block
}

// CategoryRule gives one web category an outcome on the inspected path (ADR-0057).
type CategoryRule struct {
	Category string `json:"category"`
	Action   Action `json:"action"` // readonly
}

// MalwarePolicy turns malware scanning on. The Edge scans with a ClamAV daemon.
type MalwarePolicy struct {
	Uploads   bool `json:"uploads,omitempty"`   // request bodies
	Downloads bool `json:"downloads,omitempty"` // file downloads (see ADR-0020 for which responses)
	// BlockUnscanned blocks content the Edge could not scan: larger than the scan limit, a
	// partial (range) response, or no scanner reachable. Otherwise it passes unscanned.
	BlockUnscanned bool `json:"blockUnscanned,omitempty"`
}

// DLPRule finds sensitive data in uploads, and optionally file downloads (pkg/dlp).
type DLPRule struct {
	ID        string   `json:"id"`
	Domains   []string `json:"domains,omitempty"`   // empty = every host on the inspected path
	Detectors []string `json:"detectors,omitempty"` // built-in detectors (pkg/dlp.Detectors)
	// Datasets are tenant DLP datasets by name (ADR-0029): exact values or protected
	// documents. Each match (a value, or a distinct document shingle) counts towards MinMatches.
	Datasets   []string `json:"datasets,omitempty"`
	Patterns   []string `json:"patterns,omitempty"`   // RE2 regular expressions, case-insensitive
	MinMatches int      `json:"minMatches,omitempty"` // matches needed to trigger; 0 means 1
	// Action is block (403) or allow (the request goes through and is recorded).
	Action Action `json:"action"`
	// BlockUnscanned treats content the Edge cannot fully scan as a match: larger than the
	// scan limit, an unsupported Content-Encoding, or a container it could not open (encrypted,
	// damaged, over the extraction bounds). Otherwise such content passes this rule unscanned.
	BlockUnscanned bool `json:"blockUnscanned,omitempty"`
	// Downloads also applies the rule to file downloads (ADR-0021). Uploads are always scanned.
	Downloads bool `json:"downloads,omitempty"`
}

// WebRule matches requests by host, path and method.
type WebRule struct {
	ID      string   `json:"id"`
	Domains []string `json:"domains"` // same syntax as Match.Domains; at least one
	// PathPrefixes match the start of the normalized request path (dot segments resolved,
	// duplicate slashes collapsed, case-insensitive). Empty matches every path.
	PathPrefixes []string `json:"pathPrefixes,omitempty"`
	Methods      []string `json:"methods,omitempty"` // empty matches every method
	Action       Action   `json:"action"`            // allow, block or readonly (ADR-0057)
}

// WebHeader is a request header the Edge sets for matching hosts.
type WebHeader struct {
	Domains []string `json:"domains"`
	Name    string   `json:"name"`
	Value   string   `json:"value"`
}

// PrivateApp is a private application published through Connectors (ADR-0013).
// It is reachable only by name: the Edge resolver answers Domains with synthetic addresses
// from SyntheticPrefix and brokers TCP connections to a connector of ConnectorGroup.
type PrivateApp struct {
	ID             string      `json:"id"`
	Name           string      `json:"name"`
	Domains        []string    `json:"domains"`            // same syntax as Match.Domains
	Ports          []PortRange `json:"ports"`              // TCP only; empty = no TCP access
	UDPPorts       []PortRange `json:"udpPorts,omitempty"` // UDP (ADR-0049); empty = no UDP access
	ConnectorGroup string      `json:"connectorGroup"`     // connectors of the tenant with this group serve the app
}

// SyntheticPrefix is the Edge-local pool of addresses handed out for PrivateApp names.
// It lies inside the tunnel prefix (100.64.0.0/10) and is excluded from addresses
// allocated to devices (pkg/tunneladdr).
const SyntheticPrefix = "100.96.0.0/12"

// SyntheticPrefix6 carries the same synthetic addresses for IPv6 clients (issue #92): the
// last 32 bits of an address in it are the IPv4 synthetic address of the same name. It lies
// inside fd7a:5a5e::/32, outside the device tunnel pool fd7a:5a5e::/64.
const SyntheticPrefix6 = "fd7a:5a5e:5::/96"

// FirewallPolicy is evaluated per new flow in this order:
//  1. Rules with Source=tenant, ordered by Priority ascending, first match wins.
//  2. If AllowUserRules: rules with Source=user, same ordering.
//  3. Apps[package] for the current NetworkType (if Lockdown, missing apps are blocked).
//  4. Snapshot.PrivateApps: TCP (UDP) flow whose Domain and DstPort match an entitled app's
//     Ports (UDPPorts) -> allow, Layer "ztna", RuleID "ztna:<appId>" (ADR-0013, ADR-0049).
//  5. DefaultAction.
type FirewallPolicy struct {
	DefaultAction  Action               `json:"defaultAction"`
	AllowUserRules bool                 `json:"allowUserRules"`
	Lockdown       bool                 `json:"lockdown"`
	Rules          []Rule               `json:"rules"`
	Apps           map[string]AppPolicy `json:"apps"` // key: Android package name
	// TenantApps lists the packages whose Apps entry was set by the tenant layer. Those entries are
	// mandatory, and under Lockdown only they can allow an app (ADR-0012, review D1).
	TenantApps []string `json:"tenantApps,omitempty"`
	// DisableKillSwitch lets desktop traffic leave outside the tunnel while connected. By
	// default (false) Windows and Linux clients block everything but the tunnel, the Edge
	// and Control Plane addresses, loopback, DHCP and neighbour discovery (issues #78, #79).
	DisableKillSwitch bool `json:"disableKillSwitch,omitempty"`
	// ExcludedNetworks are the CIDRs that leave the device outside the tunnel (ADR-0054): the
	// tenant's list, or the default list (RFC 1918 and fe80::/10) materialized by the Control
	// Plane; empty when the tenant enforces a full tunnel. The kill switch permits them.
	ExcludedNetworks []string `json:"excludedNetworks,omitempty"`
	// TunnelNetworks are the subnets the tenant routes through the tunnel (Workload Gateway
	// and connector routes, routed site subnets or their mapped subnets; ADR-0054). They stay
	// in the tunnel even inside an excluded network.
	TunnelNetworks []string `json:"tunnelNetworks,omitempty"`
	// LocalDomains are the DNS suffixes the device resolves through its own network's resolver
	// (ADR-0058), materialized by the Control Plane: empty when local networks are not reachable
	// or the tenant chose none. Every other name stays in the tunnel.
	LocalDomains []string `json:"localDomains,omitempty"`
	// LocalMDNS permits mDNS (.local) on the physical interfaces while connected (ADR-0058).
	LocalMDNS bool `json:"localMdns,omitempty"`
}

// AppPolicy is the per-app, per-network verdict. Empty field = not set,
// i.e. fall through to DefaultAction.
type AppPolicy struct {
	WiFi     Action `json:"wifi,omitempty"`
	Cellular Action `json:"cellular,omitempty"`
	Roaming  Action `json:"roaming,omitempty"`
}

// Rule is one firewall rule. All non-empty Match fields must match (AND); values inside one
// field are alternatives (OR).
type Rule struct {
	ID          string     `json:"id"`
	Source      RuleSource `json:"source"`
	Priority    int        `json:"priority"`
	Action      Action     `json:"action"`
	Match       Match      `json:"match"`
	Log         bool       `json:"log"`
	Description string     `json:"description,omitempty"`
	// Users and Groups limit a tenant rule to some users (ID or email) or identity provider
	// groups (issue #68). The Control Plane keeps the rule only in the snapshots of matching
	// users and clears both fields, so devices and Edges never see them.
	Users  []string `json:"users,omitempty"`
	Groups []string `json:"groups,omitempty"`
	// Posture limits a tenant rule to devices whose last posture report passes ("compliant")
	// or fails ("noncompliant") the tenant posture checks (ADR-0035). Resolved by the
	// Control Plane like Users and Groups, and cleared in snapshots.
	Posture PostureCondition `json:"posture,omitempty"`
}

// PostureCondition is the posture condition of a rule or a private app (ADR-0035).
type PostureCondition string

// Posture conditions; the empty condition matches every device.
const (
	PostureAny          PostureCondition = ""
	PostureCompliant    PostureCondition = "compliant"
	PostureNoncompliant PostureCondition = "noncompliant"
)

// Match holds the conditions of a Rule (see Rule for how they combine).
type Match struct {
	Apps      []string      `json:"apps,omitempty"`      // package names; device-only attribute
	Networks  []NetworkType `json:"networks,omitempty"`  // device-only attribute
	Protocols []string      `json:"protocols,omitempty"` // "tcp","udp","icmp","icmpv6"
	CIDRs     []string      `json:"cidrs,omitempty"`     // destination prefixes, v4 or v6
	Ports     []PortRange   `json:"ports,omitempty"`     // destination ports
	Domains   []string      `json:"domains,omitempty"`   // "example.com" exact, "*.example.com" suffix incl. apex
	// Countries (ISO 3166-1 alpha-2, upper case) and ASNs match the destination address
	// (ADR-0044). Only the Edge and the Control Plane have the data: a device answers "ask"
	// for a rule whose other conditions match, and the Control Plane decides.
	Countries []string `json:"countries,omitempty"`
	ASNs      []uint32 `json:"asns,omitempty"`
	// AuthMaxAge (seconds, at least 300; 0 = no condition) requires a recent identity
	// provider sign-in for an allow rule (ADR-0048): when the flow matches and
	// Snapshot.AuthAt is older than AuthMaxAge, or unknown, the rule answers "ask" with
	// RuleID "stepup:<rule id>" instead of allowing. Client and Edge evaluate it the same way.
	AuthMaxAge int64 `json:"authMaxAge,omitempty"`
	// SrcCIDRs match the flow's source address (Flow.SrcIP) as the Edge sees it: a LAN host
	// behind a routed Branch Connector or Workload Gateway (ADR-0041). Edge-only: devices
	// skip rules with source conditions, like the Edge skips device-only attributes.
	SrcCIDRs []string `json:"srcCidrs,omitempty"`
}

// PortRange is an inclusive destination port range.
type PortRange struct {
	From uint16 `json:"from"`
	To   uint16 `json:"to"` // inclusive; To==0 means To=From
}

// DNSPolicy is enforced by the client DNS interceptor and again by the Edge resolver.
type DNSPolicy struct {
	BlockResponse string      `json:"blockResponse"` // "nxdomain" | "zero"
	Blocklists    []Blocklist `json:"blocklists"`
	AllowDomains  []string    `json:"allowDomains,omitempty"` // override blocklists; same syntax as Match.Domains
	BlockDomains  []string    `json:"blockDomains,omitempty"`
	// RedirectQueries sends plain DNS (port 53) that devices address to other resolvers to
	// the Edge resolver, which answers with this policy, instead of blocking it (issue #63).
	// DNS over TLS and known DNS-over-HTTPS endpoints stay blocked.
	RedirectQueries bool `json:"redirectQueries,omitempty"`
	// Internal DNS (issue #62). Zone is the tenant's internal zone: the Edge answers
	// <device>.<user>.<zone> with the device's tunnel addresses. Records are answered by the
	// Edge; Forwarders send their zones to other resolvers (for example the company's own
	// DNS, through a connector). LogQueries records allowed queries as flows too.
	Zone       string         `json:"zone,omitempty"`
	Records    []DNSRecord    `json:"records,omitempty"`
	Forwarders []DNSForwarder `json:"forwarders,omitempty"`
	LogQueries bool           `json:"logQueries,omitempty"`
}

// DNSRecord is an internal record answered by the Edge resolver (issue #62).
type DNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"` // A, AAAA, CNAME, TXT
	Value string `json:"value"`
	TTL   int    `json:"ttl,omitempty"` // seconds, default 300, at most 86400
}

// DNSForwarder sends queries for Zone and its subdomains to Servers (IP or IP:port). With
// ConnectorGroup a live connector of that group asks them (ADR-0063). Without it the Edge asks
// them itself, and they must be public addresses: the Edge is not part of the company network.
type DNSForwarder struct {
	Zone           string   `json:"zone"`
	Servers        []string `json:"servers"`
	ConnectorGroup string   `json:"connectorGroup,omitempty"`
}

// Blocklist is a named list of blocked domains in one category.
type Blocklist struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category string   `json:"category"` // "ads","trackers","malware","adult",...
	Domains  []string `json:"domains"`  // inline; same syntax as Match.Domains
}

// Flow is the input to evaluation. Fields the evaluator does not know are left empty;
// on the Edge, App and Network are always empty and rules matching them are skipped.
type Flow struct {
	App      string      `json:"app,omitempty"`
	UID      int         `json:"uid,omitempty"`
	Network  NetworkType `json:"network,omitempty"`
	Protocol string      `json:"protocol"`
	// Source address as seen by the Edge: the device's tunnel address, or a workload address in a Workload Gateway's routed subnet (ADR-0015). Empty on device-side records.
	SrcIP   string `json:"srcIp,omitempty"`
	DstIP   string `json:"dstIp"`
	DstPort uint16 `json:"dstPort"`
	Domain  string `json:"domain,omitempty"` // from DNS snooping, lowercase, no trailing dot
	// DstCountry and DstASN are the destination's country and autonomous system (ADR-0044),
	// filled in by the Edge and the Control Plane before evaluation; "" / 0 when unknown.
	DstCountry string `json:"dstCountry,omitempty"`
	DstASN     uint32 `json:"dstAsn,omitempty"`
	// GeoKnown is set by the component that looked DstIP up in its country and ASN data (or
	// has no data: rules then do not match, fail open). It is never serialized, so values
	// sent by devices are not trusted. When false, a rule with Countries or ASNs whose other
	// conditions match evaluates to "ask".
	GeoKnown bool `json:"-"`
	// Now is the evaluation time for Match.AuthMaxAge (ADR-0048); zero means time.Now().
	// Never serialized.
	Now time.Time `json:"-"`
}

// StepUpPrefix starts Decision.RuleID when a rule answers "ask" because the owner's
// identity provider sign-in is too old (ADR-0048): "stepup:<rule id>".
const StepUpPrefix = "stepup:"

// Decision is the result of evaluation.
type Decision struct {
	Action Action `json:"action"`
	RuleID string `json:"ruleId,omitempty"` // "" for default, "app:<pkg>" for AppPolicy, "lockdown"
	Layer  string `json:"layer"`            // "tenant","user","app","lockdown","ztna","default","cloud","ips"
	Log    bool   `json:"log"`
}

// Envelope is the signed wire form of a Snapshot. Payload is the exact JSON bytes that were
// signed; verify Signature over Payload BEFORE unmarshalling.
type Envelope struct {
	KeyID     string `json:"keyId"`
	Algorithm string `json:"alg"`       // "ed25519" (hybrid with ML-DSA planned, ADR-0008)
	Payload   []byte `json:"payload"`   // JSON-encoded Snapshot (base64 in JSON)
	Signature []byte `json:"signature"` // base64 in JSON
}

// Evaluator is implemented in evaluate.go. It must be safe for concurrent use, and its
// compiled form must be swappable without locks on the hot path (atomic.Pointer).
//
//	func Compile(s *Snapshot) (*Compiled, error)
//	func (c *Compiled) Evaluate(f Flow, edgeMode bool) Decision
//	func (c *Compiled) EvaluateDNS(name string) (blocked bool, listID string)
//	func (c *Compiled) GeoSets() (countries []string, asns []uint32) // ADR-0044
//	func (c *Compiled) IPSMode() string // IPSOff, IPSDetect or IPSPrevent (ADR-0046)
//	func (c *Compiled) PrivateApp(name string) (PrivateApp, bool)          // name match only
//	func (c *Compiled) PrivateAppAccess(name string, port uint16) (PrivateApp, bool) // name + TCP port
//	func (c *Compiled) PrivateAppAccessUDP(name string, port uint16) (PrivateApp, bool) // name + UDP port (ADR-0049)
//	func Sign(s *Snapshot, keyID string, priv ed25519.PrivateKey) (*Envelope, error)
//	func Verify(e *Envelope, pub map[string]ed25519.PublicKey) (*Snapshot, error)
