// Package mobile is the gomobile-bound API of the Client core.
// Build: gomobile bind -target=android/arm64,android/amd64 -androidapi 29 -javapkg eu.opensase.core -o clients/android/app/libs/opensase-core.aar ./mobile
//
// CONTRACT FILE between Go core and the Android app. gomobile restrictions apply: only
// string, bool, int/int32/int64, float64, []byte, error, exported structs of those,
// and interfaces whose methods use those types.
//
// Threading: every Engine method is safe to call from any thread. Platform callbacks are
// called from Go goroutines; implementations must not block for more than a few ms,
// except for the device key methods, which wait for the security hardware.
package mobile

// Platform is implemented in Kotlin (eu.opensase.android.core.PlatformBridge).
type Platform interface {
	// ConnectionOwnerUID returns the Linux UID owning the connection, or -1 if unknown.
	// protocol is 6 (TCP) or 17 (UDP). Kotlin calls ConnectivityManager.getConnectionOwnerUid.
	ConnectionOwnerUID(protocol int, srcIP string, srcPort int, dstIP string, dstPort int) int
	// PackagesForUID returns the comma-separated package names for a UID ("" if none).
	PackagesForUID(uid int) string
	// Protect excludes a socket fd from the VPN (VpnService.protect). Needed for sockets the
	// core opens itself, even though the app is also excluded via addDisallowedApplication.
	Protect(fd int) bool
	// OnEvent delivers asynchronous events. kind: "state","flow","stats","snapshot","error","log",
	// "stepup" ({"ruleId":"stepup:<id>","domain":..,"app":..}: a flow needs a fresh identity
	// provider sign-in, ADR-0048; at most one per rule every 60 s).
	// payload is JSON (see docs/mobile-client.md, "Events").
	OnEvent(kind string, payload string)

	// The device key in the security hardware (ADR-0067). A platform without usable hardware
	// returns an error from CreateDeviceKey, and the core keeps the key in a file.

	// CreateDeviceKey creates an ECDSA P-256 key named name in place of an earlier one. The key
	// can only sign and cannot be exported. It returns the key's certificate chain, the leaf
	// first, as concatenated DER. A challenge that is not empty asks for an attestation.
	CreateDeviceKey(name string, challenge []byte) ([]byte, error)
	// SignWithDeviceKey signs a SHA-256 digest and returns an ASN.1 ECDSA signature.
	SignWithDeviceKey(name string, digest []byte) ([]byte, error)
	// DeleteDeviceKey deletes a key. It is not an error if there is none.
	DeleteDeviceKey(name string) error
}

// Engine methods (implemented in engine.go):
//
//	func NewEngine(stateDir string, platform Platform) (*Engine, error)
//	    stateDir: app-private dir for keys, certs, cached snapshot (survives restarts).
//
//	func (e *Engine) IsEnrolled() bool
//	func (e *Engine) Enroll(controlURL, provisioningKey, deviceName string) error
//	    Generates the device key (ECDSA P-256) + CSR, calls POST /v1/enroll, stores cert, CA, edges, keys.
//	func (e *Engine) Unenroll() error
//
//	func (e *Engine) Start(tunFd int, networkType string) error
//	    Takes ownership of tunFd. Runs: session setup with the Edge (PQ PSK), wireguard-go with
//	    FilteringTUN, DNS interceptor, snapshot long-poll, flow log upload, PSK rotation.
//	func (e *Engine) Stop()
//	func (e *Engine) SetNetworkType(networkType string)     // "wifi","cellular","roaming","ethernet","unknown"
//	func (e *Engine) SetLocalAddrs(addrsJSON string) error
//	    JSON []string of IP addresses of the active physical network, used as mesh direct-link
//	    LAN candidates when net.InterfaceAddrs is restricted (Android 11+). Invalid entries are
//	    ignored; at most 32 are kept; an empty array clears them and falls back to
//	    net.InterfaceAddrs. A change triggers a prompt candidate report.
//	func (e *Engine) SetPosture(postureJSON string) error
//	    JSON api.Posture collected by the host (ADR-0035); clientVersion and collectedAt are
//	    filled by the core. Call it before Enroll and Start and whenever a signal changes. The
//	    core sends it with enrolment, with POST /v1/posture at connect, every 15 minutes and
//	    after a change.
//	func (e *Engine) PostureFailing() string                // JSON []string from the current snapshot
//	func (e *Engine) StartReauth(returnTo string) (string, error)
//	    ADR-0048: POST /v1/device/reauth; returns the identity provider URL to open in the
//	    browser. returnTo is a loopback http URL or opensase://reauth; after sign-in the Control
//	    Plane redirects there with ?result=ok|denied and pushes a snapshot with a new AuthAt.
//
//	func (e *Engine) TunnelConfig() (string, error)
//	    JSON {"ipv4":"100.64.0.7/32","ipv6":"fd7a:5a5e::7/128","dns":["100.64.0.1"],"mtu":1280,
//	    "routes":["0.0.0.0/5",...,"::/0"]}
//	    Kotlin calls this BEFORE building the VpnService interface; it performs session setup.
//	    routes is TunnelRoutes() at that moment.
//
//	func (e *Engine) TunnelRoutes() string
//	    ADR-0054: JSON array of the prefixes to install as VpnService routes: everything except
//	    the snapshot's excluded networks minus its tunnel networks (full tunnel without a
//	    snapshot). After a "snapshot" event Kotlin compares it with the installed routes and
//	    rebuilds the interface when it changed.
//
//	func (e *Engine) Snapshot() string          // current snapshot JSON (unsigned payload) or ""
//	func (e *Engine) SetUserRules(json string) error   // api.UserRules JSON -> PUT /v1/self/rules
//	func (e *Engine) SetAppPolicy(pkg string, wifi, cellular, roaming string) error // convenience over SetUserRules
//	func (e *Engine) RecentFlows(limit int) string     // JSON []api.FlowRecord, newest first
//	func (e *Engine) AppStats() string                 // JSON [{"app":..,"bytesIn":..,"bytesOut":..,"allowed":..,"blocked":..}]
//	func (e *Engine) Status() string                   // JSON {"state":"connected|connecting|stopped|error","edge":..,"snapshotVersion":..,"stale":bool,"pq":true,"kex":"X25519MLKEM768","meshDirectPeers":..,"update":{"version":..,"releaseUrl":..,"autoUpdate":..} (api.ClientUpdate, omitted when none; ADR-0043)}
//	    When enrolled, "deviceKey" is "hardware" or "software" (ADR-0067).
//	    While running, "transport" is "udp" or "tcp" (WireGuard over TLS on TCP 443, ADR-0056).
//	func (e *Engine) SetTransport(mode string) error
//	    ADR-0056: "auto" (default: UDP first, TCP 443 when UDP is blocked) or "tcp" (always
//	    TCP 443). Saved in stateDir; applies at once to a running tunnel.
//	func (e *Engine) Transport() string                // the saved preference: "auto" or "tcp"
