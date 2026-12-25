// Package api defines the JSON wire types of the Control Plane and Edge HTTP APIs.
//
// CONTRACT FILE shared by mobile core, Control Plane and Edge.
//
// Transport: HTTPS, TLS 1.3 only, key exchange restricted to X25519MLKEM768 (ADR-0002).
// Device endpoints use mTLS with the device certificate issued at enrollment.
// Enrollment trust bootstrap: the device pins the SHA-256 of the provider root CA certificate,
// given as a "#sha256=<hex>" fragment of the control URL (the QR code carries URL + key + pin).
// Servers MUST send the full chain including the root, so the pinned certificate is present.
// Server identity: clients MUST check the server leaf's SPIFFE URI SAN, not only the DNS name:
// spiffe://opensase/controlplane for the Control Plane, spiffe://opensase/edge/<EdgeInfo.ID>
// for an Edge session URL (pkg/pki.ParseURI). Each server certificate has its own SANs.
// Device certificates are short-lived (24h); devices renew at 50% of the lifetime.
// Admin endpoints use "Authorization: Bearer <admin token>". The token configured on the
// Control Plane is the super-admin: every tenant, tenant creation and the Edge registry. A
// tenant admin token (AdminTokenCreated.Token, prefix "osa_") administers only its tenant
// (ST-03): other tenants answer 404 as if they did not exist, and super-admin routes 403.
//
// Control Plane endpoints:
//
//	POST /v1/enroll                     EnrollRequest -> EnrollResponse        (no client cert)
//	POST /v1/enroll/challenge           AttestationChallengeRequest -> AttestationChallenge (no client cert; for one
//	                                    enrolment with that provisioning key; 404 if the Control Plane does not
//	                                    check attestations; ADR-0067)
//	POST /v1/renew/challenge            -> AttestationChallenge (same certificates as /v1/renew; for one renewal of that
//	                                    device; 404 as above)
//	GET  /v1/snapshot                   -> policy.Envelope; ETag = version; 304 if If-None-Match matches (mTLS)
//	GET  /v1/snapshot?wait=30           long-poll: returns as soon as a newer version exists, else 304 after wait seconds
//	POST /v1/renew                      RenewRequest -> RenewResponse (mTLS device cert, still valid; new CSR with a NEW key; old serial is replaced;
//	                                    the just-superseded cert is accepted ONLY here, to retry after a lost response;
//	                                    422 if the device's key is in hardware and the new one is not attested, ADR-0067)
//	POST /v1/device/return              DeviceReturnRequest -> RenewResponse (device whose certificate has expired, on a
//	                                    connection with ReturnALPN; ADR-0074; same rules as /v1/renew; 401, 403, 422 and
//	                                    429 with ReturnRefused; 404 if the Control Plane does not know it)
//	POST /v1/device/return/challenge    -> AttestationChallenge (same connection; like /v1/renew/challenge)
//	POST /v1/device/return/sign-in      ReauthRequest -> ReauthResponse (same connection; after ReturnNeedsSignIn. The
//	                                    browser goes back to ReturnTo?result=ok&code=<one-time code, 5 min>, and the client
//	                                    sends the code with its next return; result=denied without a code)
//	GET  /v1/self/rules                 -> UserRules (the stored user layer, unmerged) (mTLS)
//	PUT  /v1/self/rules                 UserRules -> policy.Envelope (new snapshot) ; 403 if tenant disallows user rules (mTLS)
//	POST /v1/posture                    Posture -> 204 (mTLS device; ADR-0035; a changed result issues a new snapshot)
//	POST /v1/update-status              ClientUpdateStatus -> 204 (mTLS device; ADR-0065)
//	POST /v1/device/reauth              ReauthRequest -> ReauthResponse (mTLS device; ADR-0048 step-up: identity
//	                                    provider URL with forced sign-in; 409 if the tenant has no OIDC/SAML or the
//	                                    device has no owning user)
//	                                    With code=true the browser goes back to ReturnTo?result=ok&code=<one-time code,
//	                                    5 min>, and nothing changes until the device completes the sign-in. 409 without
//	                                    code=true if the device has completed one before.
//	POST /v1/device/reauth/complete     ReauthComplete -> 204 (mTLS device; records the sign-in time and issues a new
//	                                    snapshot; 403 if the code is wrong, used, expired or another device's)
//	GET  /v1/device/reauth/callback     IdP return (OIDC returns to the registered /v1/auth/oidc/callback, this path is
//	                                    an alias; SAML returns to /v1/auth/saml/{tenant}/acs): checks the
//	                                    signed-in user is the device owner, records the sign-in time (Snapshot.AuthAt),
//	                                    issues a new snapshot and redirects to ReturnTo?result=ok|denied (no auth)
//	POST /v1/site/active                SiteActiveRequest -> SiteActiveResponse (mTLS device that is a connector of
//	                                    the site; the VRRP master claims the site's routes, last claim wins; ADR-0041)
//	POST /v1/decide                     DecideRequest -> DecideResponse (mTLS device cert, or edge cert with ?device=<id>, evaluated in edge mode)
//	POST /v1/flows                      FlowBatch -> 202 (mTLS device or edge cert; with an edge cert the tenant comes from each record's DeviceID)
//	GET  /v1/edges                      -> DeviceEdges; for devices, mTLS (issue #71)
//	POST /v1/mesh/candidates            MeshCandidatesRequest -> 204 (device mTLS: report this device's mesh WireGuard key, mesh UDP port and LAN candidates; ADR-0034)
//	GET  /v1/mesh/peers                 -> MeshPeersResponse (device mTLS: the direct-link peers this device may use; empty when mesh.directLinks is false; ADR-0034)
//	GET  /v1/enroll/oidc/{tenant}/start?return_to=URL&state=S -> sign-in at the identity provider, then
//	     a redirect to URL?code=<single-use provisioning key, 5 min>&state=S (issue #68); URL is a
//	     loopback http URL or opensase://enroll
//	GET  /v1/edge/peers                 -> EdgePeers; for Edges, mTLS with edge cert (a Private Edge gets only its tenant)
//	POST /v1/edge/sessions              EdgeSessions -> 204 (edge cert; devices with a live session on that edge, sent every 10s)
//	GET  /v1/edge/categories?names=a,b  -> binary category data (pkg/categories wire format); ETag, 304; 503 if no list is loaded
//	POST /v1/edge/inspection-ca         InspectionCARequest -> InspectionCAResponse (edge cert; 403 unless the tenant has
//	                                    web.inspect on and the edge serves that tenant; ADR-0018)
//	GET  /v1/pki/ca                     -> PEM bundle of tenant CAs + snapshot public keys (JSON PKIBundle)
//
//	Connector endpoints (ADR-0013). Connector certs: spiffe://opensase/tenant/<t>/connector/<id>,
//	issued by the tenant CA, ClientAuth, 24h, renewed at 50%:
//	POST /v1/connector/enroll           ConnectorEnrollRequest -> ConnectorEnrollResponse (no client cert; connector provisioning key)
//	GET  /v1/connector/config           -> ConnectorConfig (mTLS connector cert; ETag/long-poll like /v1/snapshot)
//	POST /v1/connector/renew            RenewRequest -> RenewResponse (mTLS connector cert; same rules as /v1/renew)
//
//	POST /v1/connector/return           RenewRequest -> RenewResponse (Connector whose certificate has expired; like /v1/device/return)
//
//	POST /v1/admin/tenants              AdminTenant -> AdminTenant
//	POST /v1/admin/tenants/{t}/users    AdminUser -> AdminUser
//	POST /v1/admin/tenants/{t}/provisioning-keys   ProvisioningKeyRequest -> ProvisioningKey
//	PUT  /v1/admin/tenants/{t}/policy   TenantPolicy -> 204 (recompiles all device snapshots)
//	GET  /v1/admin/tenants/{t}/flows?limit=   -> FlowBatch
//	GET  /v1/admin/tenants/{t}/experience?since=<unix seconds, default 24 h ago>&device=<id> -> []ExperienceSummary (issue #76)
//	GET  /v1/admin/tenants/{t}/policy  -> TenantPolicy
//	POST /v1/admin/tenants/{t}/policy-test PolicyTestRequest -> PolicyTestResult (any tenant role; read only, not logged; issue #75)
//	GET  /v1/admin/tenants/{t}/devices -> []AdminDevice (internal/controlplane)
//	GET  /v1/admin/tenants/{t}/devices/{d}/posture -> DevicePosture | 404 (no report yet)
//	POST /v1/admin/tenants/{t}/devices/{d}/revoke -> 204
//	POST /v1/admin/tenants/{t}/devices/{d}/readmit -> Readmission | 404 | 409 if revoked (tenant role admin only; ADR-0074)
//	POST /v1/admin/tenants/{t}/connectors/{c}/readmit -> as above
//	GET  /v1/admin/tenants/{t}/device-return -> DeviceReturnSettings (every tenant role; ADR-0074)
//	PUT  /v1/admin/tenants/{t}/device-return DeviceReturnSettings -> DeviceReturnSettings (tenant role admin only; audited)
//	GET  /v1/admin/tenants/{t}/devices/{d}/routes -> DeviceRoutes (tenant role admin only)
//	PUT  /v1/admin/tenants/{t}/devices/{d}/routes DeviceRoutes -> DeviceRoutes (tenant role admin only)
//	GET  /v1/admin/tenants/{t}/sites      -> []Site (every tenant role; ADR-0041)
//	POST /v1/admin/tenants/{t}/sites      Site -> 201 Site (tenant admin role; audited; 409 on overlapping subnets)
//	GET  /v1/admin/tenants/{t}/sites/{id} -> Site | 404
//	PUT  /v1/admin/tenants/{t}/sites/{id} Site -> Site (tenant admin role; audited)
//	DELETE /v1/admin/tenants/{t}/sites/{id} -> 204 | 404 (tenant admin role; audited; connectors stay enrolled)
//	POST /v1/admin/edges                AdminEdge -> 201 | 409 | 404 (unknown tenant); TenantID set = Private Edge (ADR-0014)
//	GET  /v1/admin/edges                -> []AdminEdge
//	GET  /v1/admin/edges/{edge}/egress  -> EdgeEgress (super-admin; ADR-0045)
//	PUT  /v1/admin/edges/{edge}/egress  EdgeEgress -> EdgeEgress (super-admin; audited)
//	GET  /v1/admin/tenants/{t}/egress   -> TenantEgress (every tenant role; ADR-0045)
//	GET  /v1/admin/tenants/{t}/edge-features -> TenantEdgeFeatures (every tenant role; ADR-0069)
//	POST /v1/admin/edges/{e}/revoke     -> 204 | 404
//	POST /v1/admin/tenants/{t}/connectors              AdminConnectorRequest -> AdminConnectorCreated (one-time provisioning key)
//	GET  /v1/admin/tenants/{t}/connectors              -> []AdminConnector
//	POST /v1/admin/tenants/{t}/connectors/{c}/revoke   -> 204 | 404
//	GET  /v1/admin/tenants                -> []AdminTenant (a tenant admin sees only its tenant)
//	GET  /v1/admin/whoami                 -> AdminIdentity
//	GET  /v1/admin/info                   -> AdminInfo (pinned control URL for enrollment QR codes, version)
//	GET  /v1/admin/tenants/{t}/policy sets ETag; PUT accepts If-Match and answers 412 if the policy changed
//	GET  /v1/admin/saas/catalog           -> []SaaSApp (the built-in catalog, ADR-0017)
//	POST /v1/admin/tenants/{t}/admin-tokens            AdminTokenRequest -> AdminTokenCreated (token shown once)
//	GET  /v1/admin/tenants/{t}/admin-tokens            -> []AdminToken
//	POST /v1/admin/tenants/{t}/admin-tokens/{id}/revoke -> 204 | 404
//	GET  /v1/admin/tenants/{t}/audit?limit=   -> []AuditEntry (admin writes on that tenant, newest first)
//	GET  /v1/admin/audit?limit=&tenant=       -> []AuditEntry (super-admin: every entry, or one tenant)
//	GET  /v1/admin/audit/verify[?id=N&hash=H] -> AuditVerification (super-admin; hash chain check, ADR-0028)
//	GET  /v1/admin/status                     -> AdminStatus (super-admin; deployment health, issue #73)
//	GET  /v1/admin/blocklists                 -> []BuiltinBlocklist (built-in lists for builtinLists, issue #63)
//	Super-admin only (403 for a tenant admin): POST /v1/admin/tenants, /v1/admin/edges*,
//	/v1/admin/isolation-nodes* and /v1/admin/audit.
//
//	Isolation nodes (ADR-0059). Deployment-owned; certs spiffe://opensase/isolation-node/<id>
//	issued by the root CA.
//	POST /v1/admin/isolation-nodes              AdminIsolationNodeRequest -> AdminIsolationNodeCreated (super-admin; key shown once)
//	GET  /v1/admin/isolation-nodes              -> []AdminIsolationNode (super-admin)
//	POST /v1/admin/isolation-nodes/{n}/revoke   -> 204 | 404 (super-admin; audited)
//	POST /v1/admin/isolation-nodes/{n}/readmit  -> Readmission | 404 | 409 if revoked (super-admin; audited; ADR-0074)
//	GET  /v1/admin/tenants/{t}/isolation        -> IsolationStatus (tenant roles)
//	POST /v1/isolation/enroll                   IsolationEnrollRequest -> IsolationEnrollResponse (no client cert; node provisioning key)
//	GET  /v1/isolation/config                   -> IsolationNodeConfig (mTLS node cert; ETag/long-poll like /v1/snapshot)
//	POST /v1/isolation/renew                    RenewRequest -> RenewResponse (mTLS node cert)
//	POST /v1/isolation/return                   RenewRequest -> RenewResponse (node whose certificate has expired; like /v1/device/return)
//
//	Isolation node link (ADR-0059): the node dials EdgeInfo.BrokerAddr with TLS 1.3
//	(pqsession.Harden, ALPN IsolationALPN, mTLS node cert) and is the HTTP/2 CLIENT:
//	POST /v1/isolation/attach                   IsolationHello -> 200, stream of JSON lines IsolationCommand
//	POST /v1/isolation/capacity                 IsolationHello -> 204
//	POST /v1/isolation/sessions/{id}/answer     IsolationAnswer -> 204 | 404
//	POST /v1/isolation/sessions/{id}/media      bidirectional stream of udpframe datagrams -> 200 | 404
//	POST /v1/isolation/sessions/{id}/ended      IsolationEnded -> 204
//	CONNECT host:port, header IsolationSessionHeader: session ID -> 200 + bidirectional stream (remote browser egress)
//	GET  /v1/admin/tenants/{t}/users      -> []AdminUser
//	POST /v1/admin/tenants/{t}/users/{u}/export -> UserExport (admin role; audited; ADR-0036)
//	DELETE /v1/admin/tenants/{t}/users/{u}      -> UserErased | 404 (admin role; ADR-0036)
//	PUT  /v1/admin/tenants/{t}/dlp-datasets/{name}  DLPDatasetRequest -> DLPDataset (ADR-0029; only hashes are kept)
//	GET  /v1/admin/tenants/{t}/dlp-datasets         -> []DLPDataset
//	DELETE /v1/admin/tenants/{t}/dlp-datasets/{name} -> 204 | 404
//	GET  /v1/edge/dlp-datasets?tenant=T&names=a,b   -> EdgeDatasets (edge cert; edge must serve T)
//	GET  /v1/admin/categories             -> CategoryCatalog (the loaded category list, ADR-0022)
//	GET  /v1/admin/tenants/{t}/inspection-ca  -> PEM of the tenant's web inspection root (ADR-0018), to install on devices
//	GET  /v1/admin/tenants/{t}/oidc       -> TenantOIDC (HasSecret, RedirectURL; secret omitted)
//	PUT  /v1/admin/tenants/{t}/oidc       TenantOIDC -> TenantOIDC (admin role only)
//	DELETE /v1/admin/tenants/{t}/oidc     -> 204 | 404 (admin role only)
//	GET  /v1/admin/tenants/{t}/signals    -> SignalStream (every tenant role; secret omitted; ADR-0066)
//	PUT  /v1/admin/tenants/{t}/signals    SignalStream -> SignalStream (admin role only; audited)
//	DELETE /v1/admin/tenants/{t}/signals  -> 204 | 404 (admin role only; audited)
//	GET  /v1/admin/tenants/{t}/signals/events?before=ID&limit=N -> []SignalEvent, the last received first
//	                                      (every tenant role; N 1..500, default 100)
//	GET  /v1/auth/oidc/{tenant}/login     -> 302 to IdP authorize URL (no auth)
//	GET  /v1/auth/oidc/callback?state=&code= -> 303 to /admin/#/oidc-signin?token=... (no auth)
//	GET  /v1/admin/tenants/{t}/saml       -> TenantSAML (every tenant role; ADR-0047)
//	PUT  /v1/admin/tenants/{t}/saml       TenantSAML -> TenantSAML (admin role only; audited; 409 if OIDC is configured)
//	DELETE /v1/admin/tenants/{t}/saml     -> 204 | 404 (admin role only; audited)
//	GET  /v1/auth/saml/{tenant}/metadata  -> SP metadata XML (no auth)
//	GET  /v1/auth/saml/{tenant}/login     -> 302 to the IdP (HTTP-Redirect binding; no auth)
//	POST /v1/auth/saml/{tenant}/acs       SAMLResponse+RelayState form -> 303 to /admin/#/oidc-signin?token=...
//	                                      or, for enrollment, to the return URL with a provisioning key (no auth)
//	GET  /v1/admin/tenants/{t}/local-users        -> []LocalUser (admin role only; ADR-0061)
//	POST /v1/admin/tenants/{t}/local-users        LocalUserRequest -> 201 LocalUserSetup (admin role; audited)
//	GET  /v1/admin/tenants/{t}/local-users/{id}   -> LocalUser (admin role only)
//	PUT  /v1/admin/tenants/{t}/local-users/{id}   LocalUserRequest -> LocalUser (admin role; audited; email is kept)
//	DELETE /v1/admin/tenants/{t}/local-users/{id} -> 204 (admin role; audited; the user's directory entry stays)
//	POST /v1/admin/tenants/{t}/local-users/{id}/reset -> LocalUserSetup (admin role, or super-admin; audited;
//	                                      clears password and code seed, signs out the user's sessions)
//	POST /v1/auth/local/setup/info        LocalSetupToken -> LocalSetupInfo (no auth; a new seed each call, kept
//	                                      until confirmed; the token travels in the body, never in a URL)
//	POST /v1/auth/local/setup             LocalSetupRequest -> 204 (no auth; the link stops working)
//	POST /v1/auth/local/{tenant}/login    LocalLoginRequest -> LocalLoginResponse | 401 {"error":"sign-in failed"}
//	                                      (no auth; rate limited per source address; 1-hour osa_ token)
//	GET  /v1/enroll/local/{tenant}/start?return_to=URL&state=S -> HTML sign-in form for local device users;
//	                                      /v1/enroll/oidc/{tenant}/start shows it when the tenant has local device users
//	POST /v1/enroll/local/{tenant}        form (email, password, code, form token) -> 303 to the return URL with a
//	                                      provisioning key, or the form again with "sign-in failed" (no auth)
//	GET  /v1/enroll/saml/{tenant}/start?return_to=URL&state=S -> like /v1/enroll/oidc/{tenant}/start, via SAML;
//	                                      /v1/enroll/oidc/{tenant}/start redirects here when the tenant uses SAML
//	GET  /v1/admin/tenants/{t}/retention  -> TenantRetention (every tenant role; ADR-0039)
//	PUT  /v1/admin/tenants/{t}/retention  TenantRetention -> TenantRetention (tenant admin role; audited; ADR-0039)
//	GET  /v1/admin/tenants/{t}/exports    -> []ExportDestination (every tenant role; ADR-0042)
//	POST /v1/admin/tenants/{t}/exports    ExportDestination -> 201 ExportDestination (tenant admin role; audited)
//	GET  /v1/admin/tenants/{t}/exports/{id} -> ExportDestination | 404
//	PUT  /v1/admin/tenants/{t}/exports/{id} ExportDestination -> ExportDestination (tenant admin role; audited)
//	DELETE /v1/admin/tenants/{t}/exports/{id} -> 204 | 404 (tenant admin role; audited)
//	POST /v1/admin/tenants/{t}/exports/{id}/test -> ExportTestResult (tenant admin role; audited)
//	GET  /v1/admin/tenants/{t}/client-updates -> TenantClientUpdates (every tenant role; ADR-0043)
//	PUT  /v1/admin/tenants/{t}/client-updates TenantClientUpdates -> TenantClientUpdates (tenant admin role; audited)
//	GET  /v1/admin/tenants/{t}/client-updates/devices -> []ClientUpdateDevice (every tenant role; ADR-0065)
//	POST /v1/admin/tenants/{t}/client-updates/requests ClientUpdateRequestCreate -> ClientUpdateRequestResult (tenant admin role; audited)
//	DELETE /v1/admin/tenants/{t}/client-updates/requests/{id} -> 204 | 404 (tenant admin role; audited)
//
// Admin portal: the Control Plane serves the static Flutter web build at /admin/ (flag -portal-dir).
//
// Edge-cert forms of /v1/decide?device= and /v1/flows are accepted only for devices the edge
// reported via /v1/edge/sessions within the last 2 minutes. Unregistered/revoked edges get 403.
//
// Enrollment QR / deep link: opensase://enroll?control=<url-encoded control URL incl. #sha256=>&key=<provisioning key>
//
// Decision layers: "tenant","user","app","lockdown","ztna","default","cloud" (decide API), "dns" (DNS block, RuleID "dns:<listId>").
//
// Broker channel (Edge <-> Connector, ADR-0013): the connector dials EdgeInfo.BrokerAddr with
// TLS 1.3 (pqsession.Harden, ALPN "opensase-broker/1", mTLS connector cert; connector checks the
// Edge SPIFFE URI). Over that one connection the roles invert: the Edge is the HTTP/2 CLIENT and
// the connector the HTTP/2 SERVER. For each brokered TCP connection the Edge sends
//
//	POST /v1/dial   headers BrokerHeaderTarget, BrokerHeaderApp, BrokerHeaderDevice
//
// with a streaming body (client->app bytes); the connector answers 200 and streams app->client
// bytes, 403 if the target is not in one of its ConnectorConfig.Apps (name AND port), 502 if the dial fails.
// POST /v1/forward and /v1/forward-udp are the same for forwarded public names (ADR-0060): the
// target must be in ConnectorConfig.Forward and resolve to a public address. BrokerHeaderApp then
// holds the forwarding rule ID, for the connector's logs only.
// For each brokered UDP flow (ADR-0049) the Edge sends
//
//	POST /v1/dial-udp   same headers; the target port must be in the app's UDPPorts
//
// and both bodies carry datagrams framed as a 2-byte big-endian length followed by the
// payload, at most BrokerMaxDatagram bytes each. Same status codes as /v1/dial.
//
// Edge endpoints (session-setup channel, ADR-0002), mTLS with device cert:
//
//	POST /v1/session                    SessionRequest -> SessionResponse
//	GET  /v1/session/{sessionId}        204 if it is the device's live session here, else 404 (issue #70)
//	The WireGuard PSK is derived by both sides with
//	  tls.ConnectionState.ExportKeyingMaterial(pqsession.ExporterLabel, pqsession.Context(...), 32)
package api

import (
	"encoding/json"
	"time"

	"github.com/yuky2020/opensase/pkg/policy"
)

// EnrollRequest is the body of POST /v1/enroll.
type EnrollRequest struct {
	ProvisioningKey string `json:"provisioningKey"`
	DeviceName      string `json:"deviceName"`
	Platform        string `json:"platform"` // "android","linux","windows","macos","ios"
	CSRPEM          string `json:"csrPem"`   // PKCS#10, ECDSA P-256 key generated on device
	// Posture is the device's posture at enrolment (ADR-0035); the minimum OS and client
	// versions of the tenant are checked against it.
	Posture *Posture `json:"posture,omitempty"`
	// Site joins a Branch Connector to a site of the tenant at enrolment (ADR-0041), by ID
	// or name; 404 if unknown, 409 if the site has two connectors already.
	Site string `json:"site,omitempty"`
	// Attestation proves that the CSR's key is in security hardware (ADR-0067). A device with
	// none, or with one that does not verify, enrolls with a software key.
	Attestation *Attestation `json:"attestation,omitempty"`
}

// AttestationAndroidKey is the Attestation format of Android key attestation.
const AttestationAndroidKey = "android-key"

// Attestation is the statement of a device's security hardware about a key (ADR-0067), made with
// a challenge of the Control Plane. Control Planes that offer no challenge do not know it.
type Attestation struct {
	Format string   `json:"format"` // AttestationAndroidKey
	Chain  [][]byte `json:"chain"`  // DER certificates, the key's own first, the root last
}

// AttestationChallengeRequest is the body of POST /v1/enroll/challenge.
type AttestationChallengeRequest struct {
	ProvisioningKey string `json:"provisioningKey"`
}

// AttestationChallenge is a challenge for one Attestation.
type AttestationChallenge struct {
	Challenge []byte    `json:"challenge"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Values of DeviceKeyInfo.KeyProtection.
const (
	KeySoftware  = "software"
	KeyTEE       = "tee"
	KeyStrongBox = "strongbox"
)

// DeviceKeyInfo is what the Control Plane verified about a device's key (ADR-0067). It is never
// what the device says about itself.
type DeviceKeyInfo struct {
	KeyProtection string `json:"keyProtection"` // KeySoftware unless verified
	// VerifiedBoot is the phone's boot state: verified, self-signed, unverified or failed. Empty
	// for a software key.
	VerifiedBoot string `json:"verifiedBoot,omitempty"`
	// KeyMoved: the device had a software key before, which may have been copied.
	KeyMoved bool `json:"keyMoved,omitempty"`
	// KeyResult and KeyCheckedAt are the result of the last attestation: "ok" or why it was
	// refused. Empty if the device never sent one.
	KeyResult    string    `json:"keyResult,omitempty"`
	KeyCheckedAt time.Time `json:"keyCheckedAt,omitzero"`
}

// Posture is a device's self-reported posture (ADR-0035). It is advisory evidence, not
// attestation: it is sent over the device's mutual TLS channel, so it is bound to the
// device key, but a modified client can report anything. Pointer fields are nil when the
// platform cannot tell.
type Posture struct {
	OS            string    `json:"os"`        // android | windows | linux | macos | ios
	OSVersion     string    `json:"osVersion"` // dotted numeric, e.g. "14", "10.0.22631"
	ClientVersion string    `json:"clientVersion"`
	DiskEncrypted *bool     `json:"diskEncrypted,omitempty"`
	ScreenLock    *bool     `json:"screenLock,omitempty"`
	Firewall      *bool     `json:"firewall,omitempty"` // Windows
	Managed       *bool     `json:"managed,omitempty"`  // work profile, domain or MDM join
	BootTime      time.Time `json:"bootTime,omitzero"`
	CollectedAt   time.Time `json:"collectedAt"`
}

// PosturePolicy is the tenant's posture policy (ADR-0035).
type PosturePolicy struct {
	// MinOSVersion maps an OS name to its minimum version; MinClientVersion applies to
	// every platform. Both are checked at enrolment and on every report.
	MinOSVersion     map[string]string `json:"minOsVersion,omitempty"`
	MinClientVersion string            `json:"minClientVersion,omitempty"`
	// Require lists checks a device must pass: diskEncryption, screenLock, firewall
	// (Windows only), managed. A check the platform cannot report (nil) fails.
	Require []string `json:"require,omitempty"`
	// Restrict gives failing devices the restricted snapshot instead of the normal one.
	Restrict bool `json:"restrict,omitempty"`
	// RemediationDomains stay reachable from a restricted device (update servers, help pages).
	RemediationDomains []string `json:"remediationDomains,omitempty"`
}

// DevicePosture is the last posture of a device as the portal shows it.
type DevicePosture struct {
	Posture
	Failing    []string  `json:"failing"` // check names; empty when compliant
	ReportedAt time.Time `json:"reportedAt"`
}

// EnrollResponse is the reply to POST /v1/enroll: the device identity and trust material.
type EnrollResponse struct {
	TenantID       string       `json:"tenantId"`
	UserID         string       `json:"userId"`
	DeviceID       string       `json:"deviceId"`
	CertificatePEM string       `json:"certificatePem"`
	CAPEM          string       `json:"caPem"` // trust anchor for Control Plane and Edge server certs too
	Edges          []EdgeInfo   `json:"edges"`
	SnapshotKeys   []SigningKey `json:"snapshotKeys"`
	ControlURL     string       `json:"controlUrl"`
}

// EdgeInfo describes one Edge: where to set up sessions, the WireGuard endpoint and the broker address.
type EdgeInfo struct {
	ID          string `json:"id"`
	Region      string `json:"region"`
	SessionURL  string `json:"sessionUrl"`           // https://edge:8443
	WGEndpoint  string `json:"wgEndpoint"`           // host:51820
	WGPublicKey string `json:"wgPublicKey"`          // base64
	BrokerAddr  string `json:"brokerAddr,omitempty"` // host:8444, where Connectors dial (ADR-0013)
	// Priority orders Edges for devices (issue #71): lower first, default 0. Among Edges of
	// equal priority the client prefers the one with the lowest measured latency, which
	// also picks the nearest region.
	Priority int `json:"priority,omitempty"`
	// BackboneEndpoint is the host:port where other Edges reach this Edge's backbone (UDP for
	// WireGuard, TCP for the PSK exchange) (ADR-0050). Empty: the Edge is not in the backbone.
	// Only Edges read it; the Control Plane never sends it to devices.
	BackboneEndpoint string `json:"backboneEndpoint,omitempty"`
}

// DeviceEdges is the reply to GET /v1/edges: the Edges a device may use, ordered by
// priority (issue #71). Clients refresh it, so Edges added after enrolment are used too.
type DeviceEdges struct {
	Edges []EdgeInfo `json:"edges"`
	// Update is the client release the tenant recommends (ADR-0043); nil when the Control
	// Plane has no release version to recommend (development builds).
	Update *ClientUpdate `json:"update,omitempty"`
}

// ClientUpdate tells a device which client release to run (ADR-0043). Apps compare Version
// with their own version and show a notice when it is newer; the Windows service can
// install it (AutoUpdate).
type ClientUpdate struct {
	Version    string `json:"version"`              // semver without "v", e.g. "1.1.0"
	ReleaseURL string `json:"releaseUrl"`           // base URL of the release files, ends with "/"
	AutoUpdate string `json:"autoUpdate,omitempty"` // "" or "off" | "HH:MM-HH:MM" (device local time)
	// Request is set when an administrator asked this device to install Version (ADR-0065).
	Request *ClientUpdateRequest `json:"request,omitempty"`
}

// ClientUpdateRequest is an administrator's request to update one device (ADR-0065). The user
// can postpone it for PostponeHours from the moment the device first receives it; then the
// Windows and Linux services install the update. Android always waits for the user.
type ClientUpdateRequest struct {
	ID            string `json:"id"`
	PostponeHours int    `json:"postponeHours"`
}

// Phases of a ClientUpdateStatus.
const (
	UpdatePhaseIdle        = "idle"    // no request and no attempt; reported to announce CanInstall
	UpdatePhaseWaiting     = "waiting" // the user can still postpone, until InstallBy
	UpdatePhaseDownloading = "downloading"
	UpdatePhaseVerifying   = "verifying"
	UpdatePhaseInstalling  = "installing"
	UpdatePhaseDone        = "done"
	UpdatePhaseFailed      = "failed"
)

// ClientUpdateStatus is what a device reports about its updates (POST /v1/update-status).
// It is advisory, like Posture. ReportedAt is filled in by the Control Plane.
type ClientUpdateStatus struct {
	RequestID  string    `json:"requestId,omitempty"` // "" for an update the user or the window started
	Version    string    `json:"version,omitempty"`   // the version being installed
	Phase      string    `json:"phase"`
	Error      string    `json:"error,omitempty"` // at most 200 bytes, shown as plain text
	CanInstall bool      `json:"canInstall"`      // false: this device must be updated by hand
	InstallBy  time.Time `json:"installBy,omitzero"`
	ReportedAt time.Time `json:"reportedAt,omitzero"`
}

// ClientUpdateRequestCreate asks devices to update (ADR-0065). Version "" means the tenant's
// effective version. At most 500 devices.
type ClientUpdateRequestCreate struct {
	DeviceIDs []string `json:"deviceIds"`
	Version   string   `json:"version,omitempty"`
}

// ClientUpdateRequestResult tells which devices got a request and which already run Version
// or a newer one.
type ClientUpdateRequestResult struct {
	Version   string   `json:"version"`
	Requested []string `json:"requested"` // device IDs
	UpToDate  []string `json:"upToDate"`  // device IDs
}

// PendingClientUpdate is the open update request of a device.
type PendingClientUpdate struct {
	ID          string    `json:"id"`
	Version     string    `json:"version"`
	RequestedBy string    `json:"requestedBy"` // the audit log's name of the administrator
	CreatedAt   time.Time `json:"createdAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

// ClientUpdateDevice is the update state of one device that is not revoked (ADR-0065).
type ClientUpdateDevice struct {
	DeviceID      string               `json:"deviceId"`
	ClientVersion string               `json:"clientVersion"` // "" until the device reports it
	UpToDate      bool                 `json:"upToDate"`      // runs its target version or a newer one
	Request       *PendingClientUpdate `json:"request,omitempty"`
	Status        *ClientUpdateStatus  `json:"status,omitempty"` // nil: never reported (clients up to 1.3.0)
}

// TenantClientUpdates is the body of GET and PUT /v1/admin/tenants/{t}/client-updates
// (ADR-0043). RecommendedVersion "" means the Control Plane's own version.
// EffectiveVersion and ReleaseURL are filled in by GET and ignored by PUT.
type TenantClientUpdates struct {
	RecommendedVersion string `json:"recommendedVersion"`
	AutoUpdate         string `json:"autoUpdate"` // "off" (default) or "HH:MM-HH:MM"
	EffectiveVersion   string `json:"effectiveVersion,omitempty"`
	ReleaseURL         string `json:"releaseUrl,omitempty"`
}

// SigningKey is a public key that verifies policy snapshot signatures.
type SigningKey struct {
	KeyID     string `json:"keyId"`
	Algorithm string `json:"alg"`
	PublicKey []byte `json:"publicKey"`
}

// PKIBundle is the reply to GET /v1/pki/ca: tenant CAs and snapshot public keys.
type PKIBundle struct {
	CAPEM        string       `json:"caPem"`
	SnapshotKeys []SigningKey `json:"snapshotKeys"`
}

// UserRules replaces the user's whole layer (rules with Source=user + per-app policies).
type UserRules struct {
	Rules []policy.Rule               `json:"rules"`
	Apps  map[string]policy.AppPolicy `json:"apps"`
}

// TenantPrivateApp is a private app plus its entitlement. Users lists user IDs or emails;
// empty means every user of the tenant.
type TenantPrivateApp struct {
	policy.PrivateApp
	Users []string `json:"users,omitempty"`
	// Posture limits the app to compliant (or noncompliant) devices (ADR-0035).
	Posture policy.PostureCondition `json:"posture,omitempty"`
}

// ReauthRequest is the body of POST /v1/device/reauth (ADR-0048) and /v1/device/return/sign-in. ReturnTo is a loopback
// http URL or opensase://reauth, validated like the SSO enrollment return URL.
type ReauthRequest struct {
	ReturnTo string `json:"returnTo"`
	// Code says that the client completes the sign-in with a one-time code
	// (/v1/device/reauth/complete). A sign-in for a return always works like that.
	Code bool `json:"code,omitempty"`
}

// ReauthComplete is the body of POST /v1/device/reauth/complete.
type ReauthComplete struct {
	Code string `json:"code"`
}

// ReauthResponse carries the identity provider URL to open (OIDC with prompt=login and
// max_age=0, or SAML with ForceAuthn); it is valid until ExpiresAt (10 minutes).
type ReauthResponse struct {
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// DecideRequest is the body of POST /v1/decide.
type DecideRequest struct {
	Flow policy.Flow `json:"flow"`
}

// DecideResponse is the reply to POST /v1/decide; TTL is how long the decision may be cached.
type DecideResponse struct {
	Decision policy.Decision `json:"decision"` // Action is never "ask"
	TTL      int             `json:"ttlSeconds"`
}

// PolicyTestRequest asks how a device's current signed snapshot decides a sample flow
// (issue #75). Edge evaluates as the Edge does: device-only attributes (app, UID,
// network) are ignored. Flow.DstIP may be empty when Flow.Domain is set: conditions on the
// address, its country or its ASN then do not match.
type PolicyTestRequest struct {
	DeviceID string      `json:"deviceId"`
	Flow     policy.Flow `json:"flow"`
	Edge     bool        `json:"edge,omitempty"`
}

// PolicyTestResult is the reply to a policy test: the decision ("ask" resolved by the cloud
// layer, as POST /v1/decide does) and the snapshot version it came from.
type PolicyTestResult struct {
	Decision        policy.Decision `json:"decision"`
	SnapshotVersion uint64          `json:"snapshotVersion"`
	Exit            *PolicyTestExit `json:"exit,omitempty"` // nil when blocked or a private app
}

// PolicyTestExit is where an allowed flow would leave the network (ADR-0060). When the target
// is not Available, Fallback applies: "block" or "edge".
type PolicyTestExit struct {
	RuleID    string                  `json:"ruleId,omitempty"` // forwarding rule; empty when none matched
	Via       policy.ForwardingTarget `json:"via"`              // kind "edge" when no rule matched
	Fallback  string                  `json:"fallback,omitempty"`
	Available bool                    `json:"available"` // as last reported to the Control Plane
}

// FlowRecord is one logged flow with its decision and byte counts.
type FlowRecord struct {
	Start    time.Time       `json:"start"`
	End      time.Time       `json:"end,omitempty"`
	Flow     policy.Flow     `json:"flow"`
	Decision policy.Decision `json:"decision"`
	BytesOut uint64          `json:"bytesOut"`
	BytesIn  uint64          `json:"bytesIn"`
	Where    string          `json:"where"` // "device" | "device-mesh" (direct device-to-device link) | "edge" | "cloud" (decide API) | "isolation" (remote browser egress, ADR-0059)
	DeviceID string          `json:"deviceId,omitempty"`
	// SaaSApp is the catalog app (pkg/saas) that Flow.Domain belongs to. The Control Plane sets
	// it when it stores the record; values sent by devices and Edges are ignored (ADR-0017).
	SaaSApp string `json:"saasApp,omitempty"`
	// Categories are the web categories (ADR-0022) of Flow.Domain, set by the Control Plane
	// like SaaSApp (issue #27).
	Categories []string `json:"categories,omitempty"`
	// Country is the destination country (ISO 3166-1 alpha-2, ADR-0044), set by the Control
	// Plane like SaaSApp from its own data; values sent by devices and Edges are ignored.
	Country string `json:"country,omitempty"`
	// Alert is set on IPS records (Decision.Layer "ips", ADR-0046). The Control Plane keeps it
	// only on records sent with an edge cert.
	Alert *FlowAlert `json:"alert,omitempty"`
	// Egress is where a forwarded flow left the network (ADR-0060): "edge", "connector:<id>"
	// or "site:<id>"; empty when no forwarding rule matched. The Control Plane keeps it only
	// on records sent with an edge cert.
	Egress string `json:"egress,omitempty"`
	// ForwardRule is the ID of the forwarding rule that matched.
	ForwardRule string `json:"forwardRule,omitempty"`
	// MCP describes a message to an MCP server (ADR-0069). The Control Plane keeps it only on
	// web records sent with an edge cert.
	MCP *FlowMCP `json:"mcp,omitempty"`
}

// FlowMCP is one message that an AI agent sent to an MCP server. It never holds arguments,
// results, session IDs or resource URIs.
type FlowMCP struct {
	Server  string `json:"server,omitempty"`  // MCPServer.ID; empty for a server that is not in the policy
	Version string `json:"version,omitempty"` // MCP-Protocol-Version header, as sent
	// Method is the JSON-RPC method, "response" for an answer to the server, or the HTTP method
	// of a request without a message.
	Method string `json:"method,omitempty"`
	Tool   string `json:"tool,omitempty"` // tools/call only
	// WouldBlock is set in log mode on what enforce mode would refuse.
	WouldBlock bool `json:"wouldBlock,omitempty"`
}

// FlowAlert is a Suricata alert attached to a flow record (ADR-0046).
type FlowAlert struct {
	SID       uint32 `json:"sid"`
	Signature string `json:"signature"`
	Category  string `json:"category,omitempty"`
	Severity  int    `json:"severity"` // Suricata: 1 high, 2 medium, 3 low
}

// FlowBatch is the body of POST /v1/flows and the reply to the admin flows query.
type FlowBatch struct {
	Records []FlowRecord `json:"records"`
	// Probes are digital experience samples sent by devices with their flows (issue #76).
	// Edges send none; the Control Plane ignores Probes in batches sent with an edge cert.
	Probes []ExperienceSample `json:"probes,omitempty"`
}

// ExperienceSample is one digital experience measurement of a device (issue #76): a short
// burst of probes to the session endpoint of the Edge the device uses, and a DNS query
// through the tunnel resolver.
type ExperienceSample struct {
	At      time.Time `json:"at"`
	EdgeID  string    `json:"edgeId"`
	RTTms   float64   `json:"rttMs"`             // median round trip of the answered probes; 0 if none answered
	LossPct float64   `json:"lossPct"`           // share of probes without an answer, 0 to 100
	DNSms   float64   `json:"dnsMs"`             // DNS resolution time through the tunnel; 0 if not measured
	Network string    `json:"network,omitempty"` // policy.NetworkType at the time of the sample
}

// ExperienceSummary aggregates the samples of one device on one Edge since a time, for
// GET /v1/admin/tenants/{t}/experience (issue #76).
type ExperienceSummary struct {
	DeviceID string    `json:"deviceId"`
	EdgeID   string    `json:"edgeId"`
	Samples  int       `json:"samples"`
	RTTp50   float64   `json:"rttP50Ms"`
	RTTp95   float64   `json:"rttP95Ms"`
	LossPct  float64   `json:"lossPct"`  // mean of the samples
	DNSp50   float64   `json:"dnsP50Ms"` // over samples that measured DNS; 0 if none
	Last     time.Time `json:"last"`
}

// SessionRequest is the body of POST /v1/session on an Edge.
type SessionRequest struct {
	WGPublicKey string `json:"wgPublicKey"` // base64 Curve25519
	Epoch       uint64 `json:"epoch"`       // 0 for a new session; incremented on each PSK rotation
	SessionID   string `json:"sessionId,omitempty"`
}

// SessionResponse is the reply to POST /v1/session: the tunnel configuration.
type SessionResponse struct {
	SessionID      string   `json:"sessionId"`
	Epoch          uint64   `json:"epoch"`
	TunnelIPv4     string   `json:"tunnelIpv4"` // e.g. 100.64.0.7/32
	TunnelIPv6     string   `json:"tunnelIpv6"` // e.g. fd7a:5a5e::7/128
	DNSServers     []string `json:"dnsServers"` // Edge resolver, e.g. 100.64.0.1
	EdgeWGKey      string   `json:"edgeWgPublicKey"`
	WGEndpoint     string   `json:"wgEndpoint"`
	RotateAfterSec int      `json:"rotateAfterSeconds"` // client must re-run /v1/session with Epoch+1
	MTU            int      `json:"mtu"`
}

// EdgePeers is the reply to GET /v1/edge/peers: the devices and connectors an Edge accepts.
type EdgePeers struct {
	Devices    []EdgeDevice    `json:"devices"`
	Connectors []EdgeConnector `json:"connectors"` // enrolled, non-revoked connectors; Edges refuse all others
	// Egress maps tenant ID to the source addresses this Edge uses for that tenant's Internet
	// traffic (ADR-0045). Tenants not listed use the Edge's shared address.
	Egress map[string][]string `json:"egress,omitempty"`
	// Backbone lists the other Edges this Edge links to (ADR-0050). Empty when this Edge or
	// no other Edge is in the backbone.
	Backbone []BackbonePeer `json:"backbone,omitempty"`
	// IsolationNodes are the enrolled, non-revoked isolation nodes assigned to this Edge
	// (ADR-0059); Edges refuse all others.
	IsolationNodes []EdgeIsolationNode `json:"isolationNodes,omitempty"`
	// Locations maps a device ID to the ID of the backbone Edge where the device has its live
	// session (session reports of the last 5 minutes, most recent wins). Devices live on the
	// requesting Edge and devices outside its scope are omitted (ADR-0050).
	Locations map[string]string `json:"locations,omitempty"`
}

// BackbonePeer is another Edge in the backbone (ADR-0050).
type BackbonePeer struct {
	EdgeID      string `json:"edgeId"`
	Endpoint    string `json:"endpoint"`           // host:port, UDP WireGuard and TCP PSK exchange
	WGPublicKey string `json:"wgPublicKey"`        // base64, the Edge WireGuard key
	TenantID    string `json:"tenantId,omitempty"` // set for a Private Edge (ADR-0014)
}

// BackbonePSKRequest is the body of POST /v1/backbone/psk, sent over TLS on the backbone TCP
// port by the Edge with the lower ID to the other one, with its Edge certificate (ADR-0050).
// Both Edges derive the WireGuard PSK of their link from this TLS connection with
// pqsession.DerivePSK(cs, dialer key, listener key, SessionID, Epoch). Answer: 204.
type BackbonePSKRequest struct {
	SessionID string `json:"sessionId"` // random, 32 hex characters, new for every exchange
	Epoch     uint64 `json:"epoch"`
}

// EdgeConnector is a connector an Edge may accept broker connections from.
type EdgeConnector struct {
	ConnectorID string `json:"connectorId"`
	TenantID    string `json:"tenantId"`
	Group       string `json:"group"`
	// CertSerial is the connector's current certificate serial (decimal). Edges accept only
	// that certificate on the broker (ST-04).
	CertSerial string `json:"certSerial"`
}

// EdgeDevice is a device an Edge may accept, with its signed policy snapshot.
type EdgeDevice struct {
	DeviceID string          `json:"deviceId"`
	TenantID string          `json:"tenantId"`
	Snapshot policy.Envelope `json:"snapshot"`
	// CertSerial is the device's current certificate serial (decimal). Edges set up sessions
	// only with that certificate, so a superseded or never-delivered one is refused (ST-01).
	CertSerial string   `json:"certSerial"`
	Routes     []string `json:"routes,omitempty"`
	// TunnelOffset is the device's host offset in the tunnel prefixes (pkg/tunneladdr),
	// assigned by the Control Plane so the device has the same tunnel addresses on every
	// Edge (issue #70). 0: the Edge picks one (older Control Plane).
	TunnelOffset uint32 `json:"tunnelOffset,omitempty"`
	// DNSName is "<device>.<user>", unique in the tenant: the Edge answers
	// <DNSName>.<dns.zone> with the device's tunnel addresses (issue #62).
	DNSName string `json:"dnsName,omitempty"`
}

// DeviceRoutes is the body of GET/PUT /v1/admin/tenants/{tenant}/devices/{device}/routes (issue #21, slice B).
type DeviceRoutes struct {
	CIDRs []string `json:"cidrs"`
}

// Site groups the Branch Connectors of one branch office (ADR-0041). Subnets are the LAN
// prefixes behind it; in routed mode the Control Plane gives them as routes to the active
// connector (no device-routes call needed), in nat mode the connectors NAT the LAN. At most
// MaxSiteConnectors connectors form an active/standby pair (VRRP on the LAN). Active, Epoch
// and Status are read-only.
type Site struct {
	ID         string   `json:"id,omitempty"`
	Name       string   `json:"name"`
	Subnets    []string `json:"subnets"`
	Mode       string   `json:"mode"` // SiteModeNAT or SiteModeRouted
	Connectors []string `json:"connectors,omitempty"`
	// Mappings translate LAN subnets of a routed site to other subnets of the same size
	// (ADR-0051), so sites with the same LAN can coexist. The network sees only MappedTo;
	// the connector translates both directions with NETMAP.
	Mappings []SiteMapping `json:"mappings,omitempty"`
	// Egress lets forwarding rules send traffic to public addresses out of the site's own
	// internet line (ADR-0060). Off: the connector forwards only to its subnets.
	Egress    bool                  `json:"egress,omitempty"`
	Active    string                `json:"active,omitempty"` // device ID holding the routes
	Epoch     uint64                `json:"epoch,omitempty"`  // increases on every active change
	Status    []SiteConnectorStatus `json:"status,omitempty"`
	CreatedAt time.Time             `json:"createdAt,omitzero"`
	UpdatedAt time.Time             `json:"updatedAt,omitzero"`
}

// SiteMapping maps one LAN subnet of a site (Subnet, one of Site.Subnets) to the subnet the
// network uses for it (MappedTo, same prefix length, unique like any route) (ADR-0051).
type SiteMapping struct {
	Subnet   string `json:"subnet"`
	MappedTo string `json:"mappedTo"`
}

// Site modes and limits (ADR-0041).
const (
	SiteModeNAT       = "nat"
	SiteModeRouted    = "routed"
	MaxSiteConnectors = 2
)

// SiteConnectorStatus is the state of one connector of a Site.
type SiteConnectorStatus struct {
	DeviceID string    `json:"deviceId"`
	Name     string    `json:"name"`
	Online   bool      `json:"online"` // live session on an Edge
	Active   bool      `json:"active"`
	EdgeID   string    `json:"edgeId,omitempty"`
	LastSeen time.Time `json:"lastSeen,omitzero"`
	Version  string    `json:"version,omitempty"` // from the connector's posture report
}

// SiteActiveRequest is the body of POST /v1/site/active: the calling connector became the
// VRRP master of the site.
type SiteActiveRequest struct {
	SiteID string `json:"siteId"`
	// Mappings are the connector's -gateway-map translations (ADR-0051). The Control Plane
	// refuses the claim (409) when they differ from the site's, so a connector with wrong
	// mappings never holds the site's routes.
	Mappings []SiteMapping `json:"mappings,omitempty"`
}

// SiteActiveResponse reports the site's active connector after the claim.
type SiteActiveResponse struct {
	SiteID string `json:"siteId"`
	Active string `json:"active"`
	Epoch  uint64 `json:"epoch"`
}

// AdminTenant is a tenant in the admin API.
type AdminTenant struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
}

// TenantRetention is the body of GET and PUT /v1/admin/tenants/{t}/retention (ADR-0039).
// FlowDays and ExperienceDays are 0 (use the Control Plane default) or 1..MaxRetentionDays.
// DefaultFlowDays and AuditDays are filled in by GET and ignored by PUT.
type TenantRetention struct {
	FlowDays        int `json:"flowDays"`
	ExperienceDays  int `json:"experienceDays"`
	DefaultFlowDays int `json:"defaultFlowDays,omitempty"`
	AuditDays       int `json:"auditDays,omitempty"`
}

// MaxRetentionDays is the longest per-tenant retention (ADR-0039).
const MaxRetentionDays = 365

// Log export (ADR-0042): destination kinds, streams and limits.
const (
	ExportKindSyslog  = "syslog"  // RFC 5424 over TLS (RFC 5425 framing) to Address "host:port"
	ExportKindWebhook = "webhook" // HTTPS POST of NDJSON batches to URL

	ExportStreamFlows = "flows"
	ExportStreamAudit = "audit"

	MaxExportDestinations = 4
)

// ExportDestination is one log export destination of a tenant (ADR-0042). The secrets
// (Authorization, SigningSecret) are write-only: responses leave them empty and report
// HasAuthorization and HasSigningSecret instead. On PUT an empty secret keeps the stored
// value; ClearAuthorization and ClearSigningSecret remove it.
type ExportDestination struct {
	ID      string   `json:"id,omitempty"` // set by the Control Plane on POST
	Name    string   `json:"name"`         // 1..64 characters
	Kind    string   `json:"kind"`         // ExportKindSyslog | ExportKindWebhook
	Streams []string `json:"streams"`      // non-empty subset of ExportStreamFlows, ExportStreamAudit
	Enabled bool     `json:"enabled"`

	// Syslog only.
	Address string `json:"address,omitempty"` // host:port
	CAPEM   string `json:"caPem,omitempty"`   // optional PEM bundle that replaces the system roots

	// Webhook only.
	URL           string `json:"url,omitempty"`           // https:// only
	Authorization string `json:"authorization,omitempty"` // write-only: value of the Authorization header
	SigningSecret string `json:"signingSecret,omitempty"` // write-only: HMAC-SHA256 key for X-OpenSASE-Signature

	ClearAuthorization bool `json:"clearAuthorization,omitempty"` // PUT only
	ClearSigningSecret bool `json:"clearSigningSecret,omitempty"` // PUT only

	HasAuthorization bool          `json:"hasAuthorization,omitempty"` // read only
	HasSigningSecret bool          `json:"hasSigningSecret,omitempty"` // read only
	Status           *ExportStatus `json:"status,omitempty"`           // read only
}

// ExportStatus is the delivery state of an export destination (ADR-0042).
type ExportStatus struct {
	LastSuccess time.Time `json:"lastSuccess,omitzero"`
	LastError   string    `json:"lastError,omitempty"` // short and sanitised; never a secret or a response body
	LastErrorAt time.Time `json:"lastErrorAt,omitzero"`
	Sent        int64     `json:"sent"`
	Dropped     int64     `json:"dropped"` // rows deleted by retention before they were sent
	Lag         int64     `json:"lag"`     // rows not sent yet, over the destination's streams
}

// ExportTestResult is the reply to POST /v1/admin/tenants/{t}/exports/{id}/test.
type ExportTestResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// ExportEvent is one exported event (ADR-0042), sent as one NDJSON line by webhooks and as
// the MSG part of a syslog message. Event is the stored api.FlowRecord or the audit entry.
type ExportEvent struct {
	Type   string          `json:"type"` // "flow" | "audit" | "test"
	Tenant string          `json:"tenant"`
	ID     int64           `json:"id"` // row ID, monotonic per type; receivers deduplicate on Tenant+Type+ID
	At     time.Time       `json:"at"`
	Event  json.RawMessage `json:"event"`
}

// AdminIdentity is the reply to GET /v1/admin/whoami.
type AdminIdentity struct {
	// Role is "super" (the configured token) or "tenant" (an admin token of TenantID).
	Role     string `json:"role"`
	TenantID string `json:"tenantId,omitempty"`
	TokenID  string `json:"tokenId,omitempty"`
	// TenantRole is the role of a tenant admin token (ADR-0027): admin, policy-editor or viewer.
	TenantRole string `json:"tenantRole,omitempty"`
}

// Roles of tenant admin tokens (ADR-0027).
const (
	TenantRoleAdmin        = "admin"         // everything in the tenant
	TenantRolePolicyEditor = "policy-editor" // read, and PUT the tenant policy
	TenantRoleViewer       = "viewer"        // read only
)

// AdminTokenRequest creates a tenant admin token. ValidFor defaults to 90 days, at most 365.
type AdminTokenRequest struct {
	Name     string `json:"name"`
	ValidFor int    `json:"validForSeconds"`
	Role     string `json:"role,omitempty"` // TenantRole*; default admin
}

// AdminToken is a tenant admin token in the admin API, without its secret.
type AdminToken struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenantId"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	Revoked   bool      `json:"revoked"`
	LastUsed  time.Time `json:"lastUsed,omitzero"`
	Role      string    `json:"role"`
}

// AdminTokenCreated is the reply to admin token creation. Token is shown only once.
type AdminTokenCreated struct {
	AdminToken
	Token string `json:"token"`
}

// AuditEntry is one admin write (POST, PUT, DELETE under /v1/admin), recorded whatever its
// outcome. Actor is "super" or "token:<admin token ID>"; secrets are never recorded.
type AuditEntry struct {
	ID       int64     `json:"id"`
	At       time.Time `json:"at"`
	Actor    string    `json:"actor"`
	TenantID string    `json:"tenantId,omitempty"`
	Method   string    `json:"method"`
	Path     string    `json:"path"`
	Status   int       `json:"status"`
}

// AdminUser is a user in the admin API.
type AdminUser struct {
	ID    string `json:"id,omitempty"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

// UserExport is everything the Control Plane stores about one user, for a data subject
// access request (ADR-0036). Admin audit entries are not included: they record admin actions.
type UserExport struct {
	ExportedAt time.Time        `json:"exportedAt"`
	User       AdminUser        `json:"user"`
	Groups     []string         `json:"groups"`
	Devices    []ExportedDevice `json:"devices"`
	Rules      *UserRules       `json:"rules,omitempty"` // personal rule layer, if ever set
	// Identity is who the user is at the tenant's OpenID provider, Signals the security events
	// about them (ADR-0066).
	Identity   *UserIdentity        `json:"identity,omitempty"`
	Signals    []SignalEvent        `json:"signals,omitempty"`
	Flows      []FlowRecord         `json:"flows"`      // flow records of the user's devices, oldest first
	Experience []ExportedExperience `json:"experience"` // experience samples of the user's devices
}

// UserIdentity is a user's issuer and subject at an OpenID provider.
type UserIdentity struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

// ExportedDevice is a device of a UserExport, with its latest posture report if any.
type ExportedDevice struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Platform   string         `json:"platform"`
	CertSerial string         `json:"certSerial"`
	Revoked    bool           `json:"revoked"`
	CreatedAt  time.Time      `json:"createdAt"`
	Posture    *DevicePosture `json:"posture,omitempty"`
	// UpdateStatus is the device's last report about its updates (ADR-0065).
	UpdateStatus *ClientUpdateStatus `json:"updateStatus,omitempty"`
	DeviceKeyInfo
}

// ExportedExperience is an experience sample of a UserExport with its device.
type ExportedExperience struct {
	DeviceID string `json:"deviceId"`
	ExperienceSample
}

// UserErased is the reply to deleting a user (ADR-0036): the deleted devices, whose
// certificates no longer authenticate anywhere, and how many records went with them.
type UserErased struct {
	Devices    []string `json:"devices"`
	Flows      int64    `json:"flows"`
	Experience int64    `json:"experience"`
}

// ProvisioningKeyRequest asks for a device provisioning key for a user.
type ProvisioningKeyRequest struct {
	UserID   string `json:"userId"`
	MaxUses  int    `json:"maxUses"`
	ValidFor int    `json:"validForSeconds"`
}

// ProvisioningKey is a newly issued device provisioning key.
type ProvisioningKey struct {
	Key       string    `json:"key"`
	UserID    string    `json:"userId"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// TenantPolicy is the tenant layer. Rules must all have Source=tenant.
type TenantPolicy struct {
	DefaultAction  policy.Action `json:"defaultAction"`
	AllowUserRules bool          `json:"allowUserRules"`
	Lockdown       bool          `json:"lockdown"`
	// DisableKillSwitch turns the desktop kill switch off (issues #78, #79); default on.
	DisableKillSwitch bool `json:"disableKillSwitch,omitempty"`
	// ExcludedNetworks are the CIDRs that leave devices outside the tunnel (ADR-0054). Empty:
	// the default list (RFC 1918 and fe80::/10). Ignored when EnforceFullTunnel is set.
	ExcludedNetworks []string `json:"excludedNetworks,omitempty"`
	// LocalDomains are DNS suffixes that devices resolve through the resolver of their own
	// network (ADR-0058). Empty: the default list (lan, home, home.arpa, localdomain); ["-"]:
	// none. Ignored when EnforceFullTunnel is set or no network is excluded.
	LocalDomains []string `json:"localDomains,omitempty"`
	// LocalMDNS permits mDNS (.local) on the physical interfaces (ADR-0058). Same conditions.
	LocalMDNS bool `json:"localMdns,omitempty"`
	// EnforceFullTunnel sends everything into the tunnel and keeps local networks closed (ADR-0054).
	EnforceFullTunnel bool                        `json:"enforceFullTunnel,omitempty"`
	Rules             []policy.Rule               `json:"rules"`
	Apps              map[string]policy.AppPolicy `json:"apps"` // tenant-mandated per-app policy; user Apps override only if AllowUserRules
	DNS               policy.DNSPolicy            `json:"dns"`
	PrivateApps       []TenantPrivateApp          `json:"privateApps,omitempty"` // ZTNA apps (ADR-0013)
	SaaS              SaaSPolicy                  `json:"saas,omitzero"`         // SaaS app control (ADR-0017)
	Web               policy.WebPolicy            `json:"web,omitzero"`          // TLS inspection and URL rules, Edge only (ADR-0018)
	Categories        []string                    `json:"categories,omitempty"`  // web categories to block (ADR-0022)
	SafeSearch        bool                        `json:"safeSearch,omitempty"`  // force safe search and restricted video modes (ADR-0025)
	// Blocklists downloaded by the Control Plane and enforced like categories (issue #63):
	// CustomLists from the tenant's URLs, BuiltinLists by ID from the built-in catalog.
	CustomLists []CustomList `json:"customLists,omitempty"`
	// Mesh controls device-to-device traffic (ADR-0034); off without rules.
	Mesh MeshPolicy `json:"mesh,omitzero"`
	// Forwarding chooses where flows to public destinations leave the network (ADR-0060).
	Forwarding []policy.ForwardingRule `json:"forwarding,omitempty"`
	// IPS is the intrusion prevention mode on the Edge (ADR-0046), copied into snapshots.
	IPS policy.IPSPolicy `json:"ips,omitzero"`
	// Posture holds the device posture checks (ADR-0035).
	Posture      PosturePolicy `json:"posture,omitzero"`
	BuiltinLists []string      `json:"builtinLists,omitempty"`
	// Cloud-only decision data for "ask" flows, too large or too sensitive for devices.
	DecideBlockDomains []string      `json:"decideBlockDomains,omitempty"`
	DecideBlockCIDRs   []string      `json:"decideBlockCidrs,omitempty"`
	DecideDefault      policy.Action `json:"decideDefault"` // allow|block
}

// SaaSPolicy blocks applications of the built-in SaaS catalog (pkg/saas, ADR-0017). The
// Control Plane compiles it into DNS blocklists with IDs "saas:<app>", so it is enforced on
// DNS answers on the device and at the Edge, and on the TLS SNI or HTTP Host of Edge flows.
// DNS.AllowDomains still overrides it.
type SaaSPolicy struct {
	BlockApps       []string `json:"blockApps,omitempty"`       // catalog app IDs
	BlockCategories []string `json:"blockCategories,omitempty"` // catalog categories
	AllowApps       []string `json:"allowApps,omitempty"`       // exempt from BlockCategories (not from BlockApps)
}

// SaaSApp is one entry of the SaaS catalog (GET /v1/admin/saas/catalog).
type SaaSApp struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Domains  []string `json:"domains"`
}

// RenewRequest is the body of POST /v1/renew and POST /v1/connector/renew.
type RenewRequest struct {
	CSRPEM string `json:"csrPem"` // PKCS#10 for a freshly generated ECDSA P-256 key
	// Attestation proves that the new key is in security hardware (ADR-0067). A device whose
	// key is in hardware cannot renew without it. Not used by Connectors.
	Attestation *Attestation `json:"attestation,omitempty"`
}

// RenewResponse is the reply to a certificate renewal.
type RenewResponse struct {
	CertificatePEM string `json:"certificatePem"` // device cert followed by the tenant CA
	CAPEM          string `json:"caPem"`
}

// ReturnALPN is the first ALPN protocol that a client offers to return with an expired
// certificate (ADR-0074). The connection then reaches only the return routes. The client must
// offer "http/1.1" too, which is what the Control Plane selects.
const ReturnALPN = "opensase-return/1"

// DeviceReturnRequest is the body of POST /v1/device/return.
type DeviceReturnRequest struct {
	RenewRequest
	// Code is the one-time code that a sign-in in the browser brought back.
	Code string `json:"code,omitempty"`
}

// Reasons of a refused return.
const (
	// ReturnNeedsSignIn: the certificate expired too long ago and the owner has to sign in.
	ReturnNeedsSignIn = "sign-in"
	// ReturnNeedsReadmission: as above, but nobody can sign in for it: an administrator has to
	// readmit it.
	ReturnNeedsReadmission = "readmit"
	// ReturnSuperseded: a newer certificate was issued and used.
	ReturnSuperseded = "superseded"
	// ReturnRevoked: revoked or deleted, or its user is not active.
	ReturnRevoked = "revoked"
	// ReturnHardwareKey: the new key must be in security hardware, with a valid attestation.
	ReturnHardwareKey = "hardware-key"
)

// ReturnRefused is the reply to a refused return. Reason is "" when trying again may help.
type ReturnRefused struct {
	Error  string `json:"error"`
	Reason string `json:"reason,omitempty"`
}

// DeviceReturnSettings is the body of GET and PUT /v1/admin/tenants/{t}/device-return.
type DeviceReturnSettings struct {
	// WindowDays is for how many days after the expiry of their certificate devices and
	// Connectors return by themselves: 0 (never) to MaxReturnWindowDays, 30 by default.
	WindowDays int `json:"windowDays"`
}

// MaxReturnWindowDays is the largest DeviceReturnSettings.WindowDays.
const MaxReturnWindowDays = 90

// Readmission is the reply to a readmit request: the identity may return once until then.
type Readmission struct {
	Until time.Time `json:"until"`
}

// ReturnInfo is the state of an expired identity, in the admin views.
type ReturnInfo struct {
	// ReturnAskedAt is when it last tried to return and needed a sign-in or a readmission.
	ReturnAskedAt time.Time `json:"returnAskedAt,omitzero"`
	// ReadmittedUntil is set while a readmission waits to be used.
	ReadmittedUntil time.Time `json:"readmittedUntil,omitzero"`
}

// EdgeSessions is the body of POST /v1/edge/sessions: the peers with a live session on that Edge.
type EdgeSessions struct {
	DeviceIDs    []string `json:"deviceIds"`
	ConnectorIDs []string `json:"connectorIds,omitempty"` // connectors with a live broker connection
	// Handshakes maps device ID to the Unix time of its last WireGuard handshake on this Edge
	// (ADR-0050). When a device has sessions on two Edges, the Control Plane locates it on the
	// Edge with the most recent handshake.
	Handshakes map[string]int64 `json:"handshakes,omitempty"`
	// Endpoints maps device ID to the WireGuard outer UDP ip:port the Edge observed for it (ADR-0034).
	Endpoints map[string]string `json:"endpoints,omitempty"`
	// EgressMissing lists assigned egress addresses (ADR-0045) that are not configured on the
	// Edge host, so the Control Plane can show them to the operator.
	EgressMissing []string `json:"egressMissing,omitempty"`
	// IPS is the state of the Edge's Suricata sidecars (ADR-0046): "up" when a Suricata
	// writer is connected to the EVE socket and sent stats recently, "down" otherwise. Empty
	// when the Edge runs without IPS (-ips-eve-socket "").
	IPS string `json:"ips,omitempty"`
	// Isolation reports the isolation nodes connected to this Edge (ADR-0059).
	Isolation []EdgeIsolationReport `json:"isolation,omitempty"`
	// Features lists what this Edge can enforce (EdgeFeature...). An Edge ignores policy fields
	// that it does not know, so the Control Plane has to tell the admin (ADR-0069).
	Features []string `json:"features,omitempty"`
}

// EdgeFeatureMCP means that the Edge applies WebPolicy.MCP (ADR-0069).
const EdgeFeatureMCP = "mcp"

// TenantEdgeFeatures is the reply to GET /v1/admin/tenants/{t}/edge-features: what the Edges
// that serve the tenant can enforce.
type TenantEdgeFeatures struct {
	Edges []EdgeFeatures `json:"edges"`
}

// EdgeFeatures is one Edge in TenantEdgeFeatures.
type EdgeFeatures struct {
	EdgeID    string   `json:"edgeId"`
	Region    string   `json:"region,omitempty"`
	Reporting bool     `json:"reporting"` // false: no report in the last 5 minutes, Features is unknown
	Features  []string `json:"features"`
}

// EdgeEgress is the body of GET and PUT /v1/admin/edges/{edge}/egress (ADR-0045): the
// dedicated egress addresses of tenants on one Edge. Missing is filled in by GET from the
// Edge's last report and ignored by PUT.
type EdgeEgress struct {
	Assignments []EgressAssignment `json:"assignments"`
	Missing     []string           `json:"missing,omitempty"`
}

// EgressAssignment gives one tenant dedicated source addresses on an Edge. The first version
// uses one IPv4 and at most one IPv6 address per tenant per Edge.
type EgressAssignment struct {
	TenantID  string   `json:"tenantId"`
	Addresses []string `json:"addresses"`
}

// TenantEgress is the reply to GET /v1/admin/tenants/{t}/egress: the tenant's dedicated
// egress addresses on every Edge, to copy into SaaS allowlists (ADR-0045).
type TenantEgress struct {
	Edges []TenantEdgeEgress `json:"edges"`
}

// TenantEdgeEgress is one Edge in TenantEgress.
type TenantEdgeEgress struct {
	EdgeID    string   `json:"edgeId"`
	Region    string   `json:"region,omitempty"`
	Addresses []string `json:"addresses"` // empty: the Edge's shared address
}

// AdminEdge is a registered Edge in the admin API.
type AdminEdge struct {
	ID string `json:"id"`
	// TenantID binds the Edge to one tenant (a Private Edge, ADR-0014); "" = public multi-tenant
	// Edge. Set at registration only.
	TenantID  string    `json:"tenantId,omitempty"`
	Revoked   bool      `json:"revoked"`
	CreatedAt time.Time `json:"createdAt,omitzero"`
}

// Broker request headers (ADR-0013).
const (
	BrokerALPN         = "opensase-broker/1"
	BrokerHeaderTarget = "X-Opensase-Target" // "name:port", name is the PrivateApp domain the client resolved
	BrokerHeaderApp    = "X-Opensase-App"    // PrivateApp.ID
	BrokerHeaderDevice = "X-Opensase-Device" // device ID, for connector logs
	// BrokerDNSPath takes a DNS query in wire format for a forwarded zone and answers with the
	// server's reply; BrokerHeaderTarget is the server's "IP:port" (ADR-0063).
	BrokerDNSPath     = "/v1/dns"
	BrokerMaxDatagram = 8192 // largest UDP payload carried by POST /v1/dial-udp (ADR-0049)
)

// Isolation node link (ADR-0059).
const (
	IsolationALPN          = "opensase-isolation/1"
	IsolationSessionHeader = "Opensase-Isolation-Session" // on CONNECT: the session the egress belongs to
)

// AdminIsolationNodeRequest is the body of POST /v1/admin/isolation-nodes.
type AdminIsolationNodeRequest struct {
	Name  string   `json:"name"`
	Edges []string `json:"edges"` // edge IDs the node connects to
}

// AdminIsolationNodeCreated is the reply to POST /v1/admin/isolation-nodes. ProvisioningKey is
// shown once and stored only as a hash.
type AdminIsolationNodeCreated struct {
	Node            AdminIsolationNode `json:"node"`
	ProvisioningKey string             `json:"provisioningKey"`
}

// AdminIsolationNode is an isolation node as the super-admin sees it. The fields after Revoked
// come from the latest Edge reports.
type AdminIsolationNode struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Edges           []string  `json:"edges"`
	CreatedAt       time.Time `json:"createdAt"`
	Enrolled        bool      `json:"enrolled"`
	Revoked         bool      `json:"revoked"`
	LastSeen        time.Time `json:"lastSeen,omitzero"`
	EdgesConnected  []string  `json:"edgesConnected,omitempty"`
	Slots           int       `json:"slots"`
	InUse           int       `json:"inUse"`
	Version         string    `json:"version,omitempty"`
	ChromiumVersion string    `json:"chromiumVersion,omitempty"`
	ChromiumBuilt   time.Time `json:"chromiumBuilt,omitzero"`
	ReturnInfo
}

// IsolationStatus is the reply to GET /v1/admin/tenants/{t}/isolation.
type IsolationStatus struct {
	// Available is true when an Edge serving the tenant reported a node in the last 2 minutes.
	Available bool `json:"available"`
	// Sessions is the tenant's open isolation sessions.
	Sessions int `json:"sessions"`
	// OldClients counts the tenant's devices whose client is too old for isolate (they get block).
	OldClients int `json:"oldClients"`
}

// IsolationEnrollRequest is the body of POST /v1/isolation/enroll.
type IsolationEnrollRequest struct {
	ProvisioningKey string `json:"provisioningKey"`
	CSR             []byte `json:"csr"` // PEM, ECDSA P-256
}

// IsolationEnrollResponse is the reply to POST /v1/isolation/enroll.
type IsolationEnrollResponse struct {
	NodeID   string `json:"nodeId"`
	Cert     []byte `json:"cert"`     // PEM leaf
	CABundle []byte `json:"caBundle"` // PEM root CA, to verify Edges and the Control Plane
}

// IsolationNodeConfig is the reply to GET /v1/isolation/config.
type IsolationNodeConfig struct {
	NodeID string          `json:"nodeId"`
	Edges  []IsolationEdge `json:"edges"`
}

// IsolationEdge is an Edge an isolation node connects to.
type IsolationEdge struct {
	EdgeID string `json:"edgeId"`
	Addr   string `json:"addr"` // the Edge's broker host:port
}

// EdgeIsolationNode is an isolation node an Edge accepts (EdgePeers.IsolationNodes).
type EdgeIsolationNode struct {
	NodeID     string `json:"nodeId"`
	Name       string `json:"name"`
	CertSerial string `json:"certSerial"` // decimal; Edges accept only this certificate
}

// EdgeIsolationReport is the state of one isolation node connected to an Edge
// (EdgeSessions.Isolation).
type EdgeIsolationReport struct {
	NodeID          string         `json:"nodeId"`
	Slots           int            `json:"slots"`
	InUse           int            `json:"inUse"`
	Version         string         `json:"version,omitempty"`
	ChromiumVersion string         `json:"chromiumVersion,omitempty"`
	ChromiumBuilt   time.Time      `json:"chromiumBuilt,omitzero"`
	PerTenant       map[string]int `json:"perTenant,omitempty"` // open sessions per tenant
}

// IsolationHello is the body of POST /v1/isolation/attach and /v1/isolation/capacity.
type IsolationHello struct {
	Slots           int       `json:"slots"`
	Free            int       `json:"free"`
	Version         string    `json:"version"`
	ChromiumVersion string    `json:"chromiumVersion"`
	ChromiumBuilt   time.Time `json:"chromiumBuilt,omitzero"`
}

// IsolationCommand is one line of the attach stream.
type IsolationCommand struct {
	Op        string `json:"op"` // "start" | "stop"
	SessionID string `json:"sessionId"`
	Tenant    string `json:"tenant,omitempty"`
	DeviceID  string `json:"deviceId,omitempty"`
	URL       string `json:"url,omitempty"`
	Offer     string `json:"offer,omitempty"`     // SDP with the browser's candidates (non-trickle)
	Candidate string `json:"candidate,omitempty"` // "ip:port": the only ICE candidate the node announces
	Width     int    `json:"width,omitempty"`
	Height    int    `json:"height,omitempty"`
	Reason    string `json:"reason,omitempty"` // stop only

	// InspectionRoot is the tenant's web inspection root (PEM, CA certificates only) on
	// "start": session egress goes through the Edge's inspected path, so the session's
	// Chromium must trust it (ADR-0059, #143).
	InspectionRoot string `json:"inspectionRoot,omitempty"`
}

// IsolationAnswer is the body of POST /v1/isolation/sessions/{id}/answer.
type IsolationAnswer struct {
	SDP string `json:"sdp"`
}

// IsolationEnded is the body of POST /v1/isolation/sessions/{id}/ended.
type IsolationEnded struct {
	Reason string `json:"reason"` // "idle" | "max-duration" | "viewer-closed" | "stopped" | "error"
}

// WGOverTLSALPN is the ALPN protocol on the Edge session port (normally TCP 443) whose
// connections carry WireGuard packets, each prefixed with a 2-byte big-endian length. Clients
// use it when UDP to the Edge is blocked (ADR-0056). Same TLS as session setup: pqsession.Harden,
// mTLS device certificate.
const WGOverTLSALPN = "opensase-wg/1"

// ConnectorEnrollRequest is the body of POST /v1/connector/enroll.
type ConnectorEnrollRequest struct {
	ProvisioningKey string `json:"provisioningKey"`
	CSRPEM          string `json:"csrPem"`
}

// ConnectorEnrollResponse is the reply to POST /v1/connector/enroll: the connector identity.
type ConnectorEnrollResponse struct {
	TenantID       string `json:"tenantId"`
	ConnectorID    string `json:"connectorId"`
	Group          string `json:"group"`
	CertificatePEM string `json:"certificatePem"`
	CAPEM          string `json:"caPem"`
	ControlURL     string `json:"controlUrl"`
}

// ConnectorConfig tells a connector which Edges to keep a broker connection to and which apps
// it may dial (the apps of its group). Version increases on every change.
type ConnectorConfig struct {
	Version uint64              `json:"version"`
	Edges   []EdgeInfo          `json:"edges"`
	Apps    []policy.PrivateApp `json:"apps"`
	// Forward lists the public names the connector may dial for forwarding rules (ADR-0060).
	// It refuses a listed name that resolves to a private, loopback or link-local address.
	Forward []ConnectorForward `json:"forward,omitempty"`
	// DNS lists the forwarded zones that the connector may ask to their servers (ADR-0063).
	DNS []policy.DNSForwarder `json:"dns,omitempty"`
}

// ConnectorForward is one forwarding permission of a connector (ADR-0060), compiled from the
// tenant's forwarding rules that target its group.
type ConnectorForward struct {
	Domains  []string           `json:"domains"`            // same syntax as Match.Domains
	Ports    []policy.PortRange `json:"ports,omitempty"`    // TCP; empty = no TCP
	UDPPorts []policy.PortRange `json:"udpPorts,omitempty"` // UDP; empty = no UDP
}

// AdminConnectorRequest creates a connector in the admin API.
type AdminConnectorRequest struct {
	Name  string `json:"name"`
	Group string `json:"group"` // default "default"
}

// AdminConnector is a connector in the admin API.
type AdminConnector struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenantId"`
	Name      string    `json:"name"`
	Group     string    `json:"group"`
	Revoked   bool      `json:"revoked"`
	CreatedAt time.Time `json:"createdAt"`
	LastSeen  time.Time `json:"lastSeen,omitempty"` // last time an Edge reported a live broker connection
	ReturnInfo
}

// AdminConnectorCreated is the reply to connector creation, with its one-time provisioning key.
type AdminConnectorCreated struct {
	Connector       AdminConnector `json:"connector"`
	ProvisioningKey string         `json:"provisioningKey"` // single use, 24h
}

// InspectionCARequest asks the Control Plane for an Edge's inspection intermediate of one
// tenant (ADR-0018). CSR is a PEM PKCS#10 request for a P-256 key the Edge generated.
type InspectionCARequest struct {
	TenantID string `json:"tenantId"`
	CSR      string `json:"csr"`
}

// InspectionCAResponse carries the intermediate followed by the tenant inspection root (PEM).
type InspectionCAResponse struct {
	Chain     string    `json:"chain"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// CategoryCatalog describes the web category list the Control Plane loaded (ADR-0022).
type CategoryCatalog struct {
	Source     string        `json:"source"`
	Licence    string        `json:"licence"`
	URL        string        `json:"url"`
	Version    string        `json:"version,omitempty"` // "" when no list is loaded
	LoadedAt   time.Time     `json:"loadedAt,omitzero"`
	Categories []WebCategory `json:"categories"`
}

// WebCategory is one category of the list.
type WebCategory struct {
	Name        string   `json:"name"`
	Title       string   `json:"title,omitempty"`
	Description string   `json:"description,omitempty"`
	Type        string   `json:"type"` // black | white (allow lists, cannot be blocked)
	Domains     int      `json:"domains"`
	URLs        int      `json:"urls,omitempty"` // URL (path) entries, enforced on the inspected path
	Aliases     []string `json:"aliases,omitempty"`
}

// AdminInfo describes the Control Plane to admin clients (GET /v1/admin/info).
type AdminInfo struct {
	// ControlURL is the URL devices enroll with, including the "#sha256=<root pin>" fragment.
	ControlURL string   `json:"controlUrl,omitempty"`
	RootSHA256 string   `json:"rootSha256"`
	Version    string   `json:"version"`
	Features   []string `json:"features,omitempty"`
}

// AuditVerification is the result of checking the admin audit hash chain (ADR-0028).
type AuditVerification struct {
	OK       bool   `json:"ok"`
	Entries  int    `json:"entries"`
	HeadID   int64  `json:"headId"`
	Head     string `json:"head"` // hex SHA-256 of the newest entry: publish it to pin the history
	AnchorID int64  `json:"anchorId,omitempty"`
	BadID    int64  `json:"badId,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// Pinned is the result of the id/hash check: match, mismatch, missing or removed by retention.
	Pinned string `json:"pinned,omitempty"`
}

// DLPDatasetRequest creates or replaces a DLP dataset (ADR-0029). For kind "values", Values
// are the records to protect (1 to 4 words each). For kind "document", Documents are files
// (text, Office, PDF, ZIP...) whose text is fingerprinted. The Control Plane keeps only keyed
// hashes and discards the content.
type DLPDatasetRequest struct {
	Kind      string     `json:"kind"` // values | document | records
	Values    []string   `json:"values,omitempty"`
	Documents [][]byte   `json:"documents,omitempty"`
	Records   [][]string `json:"records,omitempty"` // rows of fields (kind records, issue #75)
}

// DLPDataset describes a stored dataset.
type DLPDataset struct {
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	Entries   int       `json:"entries"` // distinct values or document shingles
	UpdatedAt time.Time `json:"updatedAt"`
}

// EdgeDatasets carries datasets to an Edge: the HMAC key and the sorted 64-bit hashes
// (8 bytes each, big-endian).
type EdgeDatasets struct {
	Datasets []EdgeDataset `json:"datasets"`
}

// EdgeDataset is one dataset for an Edge.
type EdgeDataset struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Key    []byte `json:"key"`
	Hashes []byte `json:"hashes"`
}

// TenantOIDC configures OpenID Connect sign-in for tenant admins (issue #17, slice B, ADR-0031).
// GroupRoles maps IdP group names to tenant roles ("admin", "policy-editor", "viewer").
// On GET, ClientSecret is omitted and HasSecret indicates whether a secret is configured.
// RedirectURL is the callback URL to configure with the identity provider.
type TenantOIDC struct {
	Issuer       string            `json:"issuer"`
	ClientID     string            `json:"clientId"`
	ClientSecret string            `json:"clientSecret,omitempty"`
	HasSecret    bool              `json:"hasSecret,omitempty"`
	GroupRoles   map[string]string `json:"groupRoles"`
	RedirectURL  string            `json:"redirectUrl,omitempty"`
}

// SignalStream configures the stream of security events (OpenID Shared Signals Framework) that
// the Control Plane polls at the tenant's identity provider (ADR-0066). The stream must exist at
// the provider, with poll delivery (RFC 8936). Received events are recorded, and those in SignInOn
// also require a new sign-in.
type SignalStream struct {
	Issuer string `json:"issuer"`
	// StreamID is needed only if the client has several streams with poll delivery.
	StreamID string `json:"streamId,omitempty"`
	// TokenURL is the provider's OAuth token endpoint; empty means the one in the issuer's
	// OpenID discovery document.
	TokenURL string `json:"tokenUrl,omitempty"`
	ClientID string `json:"clientId"`
	// ClientSecret is omitted on GET. On PUT it can be left out to keep the stored one, if Issuer
	// and TokenURL stay the same.
	ClientSecret string `json:"clientSecret,omitempty"`
	HasSecret    bool   `json:"hasSecret,omitempty"`
	// MatchEmail also accepts events that name a user by email address. Without it only issuer
	// and subject count, which are stored at the user's sign-in with OpenID Connect.
	MatchEmail bool `json:"matchEmail,omitempty"`
	// SignInOn lists the event types after which the user's devices keep only restricted access
	// until the user signs in again: "session-revoked", and "credential-change" (only when a
	// credential was revoked or deleted). Empty: events are only recorded. Removing the last one
	// also releases the devices that wait for a sign-in.
	SignInOn []string            `json:"signInOn,omitempty"`
	Status   *SignalStreamStatus `json:"status,omitempty"` // read only
}

// SignalStreamStatus is the state of a SignalStream since its settings were saved.
type SignalStreamStatus struct {
	LastPollAt    time.Time `json:"lastPollAt,omitzero"`
	LastSuccessAt time.Time `json:"lastSuccessAt,omitzero"`
	LastError     string    `json:"lastError,omitempty"` // of the last poll; empty if it succeeded
	Refused       int64     `json:"refused"`             // event tokens that failed the checks
	LastRefusedAt time.Time `json:"lastRefusedAt,omitzero"`
	LastRefused   string    `json:"lastRefused,omitempty"` // why
	// PausedAt is set when events asked too many users for a new sign-in within an hour. From
	// then on they have no effect (result "held") until an admin saves the stream again.
	PausedAt time.Time `json:"pausedAt,omitzero"`
}

// SignalEvent is a security event from the identity provider (ADR-0066).
type SignalEvent struct {
	ID int64 `json:"id"`
	// Type is "session-revoked", "credential-change", "device-compliance-change",
	// "risk-level-change", "verification", "stream-updated" or "other".
	Type string `json:"type"`
	// Detail tells events of one type apart: the kind of credential change, the new compliance
	// status or the new risk level.
	Detail string `json:"detail,omitempty"`
	// Result is "sign-in-required" (at least one device needs a new sign-in), "held" (it would,
	// but reactions are paused), "recorded" (about a known user, access did not change),
	// "no-user" or "ignored" (a type with no use here).
	Result     string      `json:"result"`
	Users      []AdminUser `json:"users,omitempty"`
	EventAt    time.Time   `json:"eventAt"`
	ReceivedAt time.Time   `json:"receivedAt"`
}

// TenantSAML configures SAML 2.0 sign-in for tenant admins and device enrollment (ADR-0047).
// A tenant uses either TenantOIDC or TenantSAML. Exactly one of IDPMetadataXML and
// IDPMetadataURL is set on PUT; the URL is fetched by the Control Plane (public addresses
// only). GroupAttribute names the assertion attribute holding group names, GroupRoles maps
// them to tenant roles like TenantOIDC.GroupRoles. The Control Plane generates the SP key
// pair: SPCertificate (PEM), EntityID, ACSURL and MetadataURL are read-only, filled on GET,
// and IDPEntityID is read-only too (parsed from the metadata).
type TenantSAML struct {
	IDPMetadataXML string            `json:"idpMetadataXml,omitempty"`
	IDPMetadataURL string            `json:"idpMetadataUrl,omitempty"`
	GroupAttribute string            `json:"groupAttribute"`
	GroupRoles     map[string]string `json:"groupRoles"`
	IDPEntityID    string            `json:"idpEntityId,omitempty"`
	EntityID       string            `json:"entityId,omitempty"`
	ACSURL         string            `json:"acsUrl,omitempty"`
	MetadataURL    string            `json:"metadataUrl,omitempty"`
	SPCertificate  string            `json:"spCertificate,omitempty"`
}

// AdminStatus is the reply to GET /v1/admin/status (super-admin): the health of the
// deployment for the portal status page (issue #73).
type AdminStatus struct {
	Edges              []EdgeStatus `json:"edges"`
	DevicesEnrolled    int          `json:"devicesEnrolled"`
	DevicesOnline      int          `json:"devicesOnline"` // live sessions reported by the Edges
	ConnectorsTotal    int          `json:"connectorsTotal"`
	ConnectorsOnline   int          `json:"connectorsOnline"` // broker connection reported in the last 5 minutes
	Certificates       []CertExpiry `json:"certificates"`
	AuditChain         string       `json:"auditChain"`             // "ok", "broken" or "unknown" (not checked yet)
	Leader             bool         `json:"leader"`                 // this replica runs the singleton jobs
	CategoryListAgeSec int64        `json:"categoryListAgeSeconds"` // -1 if no list is loaded
	GeoDataAgeSec      int64        `json:"geoDataAgeSeconds"`      // country/ASN data (ADR-0044); -1 if not loaded or disabled
}

// EdgeStatus is one Edge in AdminStatus.
type EdgeStatus struct {
	ID        string `json:"id"`
	Region    string `json:"region"`
	Sessions  int    `json:"sessions"`
	Reporting bool   `json:"reporting"` // reported its sessions in the last 5 minutes
	// IPS is the last IPS state the Edge reported in EdgeSessions.IPS ("up" or "down"),
	// empty when the Edge runs without IPS or has not reported in the last 5 minutes.
	IPS string `json:"ips,omitempty"`
}

// CertExpiry is one certificate in AdminStatus.
type CertExpiry struct {
	Name     string    `json:"name"`
	NotAfter time.Time `json:"notAfter"`
}

// CustomList is a domain blocklist the Control Plane downloads from URL (https only) and
// refreshes every 6 hours (issue #63). Formats: hosts file, one domain per line, or
// domain-only adblock rules.
type CustomList struct {
	ID    string `json:"id"`              // [a-z0-9-], unique in the tenant
	Title string `json:"title,omitempty"` // display name
	URL   string `json:"url"`
}

// BuiltinBlocklist is one entry of GET /v1/admin/blocklists, the lists a tenant policy can
// enable by ID in builtinLists (issue #63).
type BuiltinBlocklist struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	URL     string `json:"url"`
	Licence string `json:"licence"`
}

// MeshPolicy is the tenant's device-to-device policy (ADR-0034).
type MeshPolicy struct {
	Rules []MeshRule `json:"rules,omitempty"`
	// DirectLinks lets devices that see each other connect directly instead of through the
	// Edge (the Edge then does not inspect that traffic). Off by default.
	DirectLinks bool `json:"directLinks,omitempty"`
}

// MeshRule allows flows from the From devices to the To devices.
type MeshRule struct {
	ID       string             `json:"id"`
	From     MeshSelector       `json:"from"`
	To       MeshSelector       `json:"to"`
	Protocol string             `json:"protocol,omitempty"` // tcp, udp, icmp, icmpv6; empty: any
	Ports    []policy.PortRange `json:"ports,omitempty"`
}

// MeshSelector selects devices of the tenant: all of them, those of some users, or some
// devices. Sites (IDs or names of routed sites, ADR-0053) selects the hosts in those sites'
// subnets; All never selects sites.
type MeshSelector struct {
	All     bool     `json:"all,omitempty"`
	Users   []string `json:"users,omitempty"`
	Devices []string `json:"devices,omitempty"`
	Sites   []string `json:"sites,omitempty"`
}

// Mesh direct-link candidate kinds and limits (ADR-0034).
const (
	MeshCandidateLAN    = "lan"
	MeshCandidatePublic = "public"
	MaxMeshCandidates   = 16
)

// MeshCandidate is one UDP address at which a device's mesh WireGuard listener may be
// reached (ADR-0034).
type MeshCandidate struct {
	Addr string `json:"addr"` // ip:port
	Kind string `json:"kind"` // MeshCandidateLAN ("lan") or MeshCandidatePublic ("public")
}

// MeshCandidatesRequest is the body of POST /v1/mesh/candidates: a device reports its mesh
// WireGuard public key, mesh UDP listening port and LAN endpoint candidates (ADR-0034).
type MeshCandidatesRequest struct {
	WGPublicKey string          `json:"wgPublicKey"`          // base64 Curve25519
	MeshPort    uint16          `json:"meshPort"`             // UDP listening port; TLS handshake runs on meshPort+1
	Candidates  []MeshCandidate `json:"candidates,omitempty"` // LAN candidates (at most MaxMeshCandidates)
}

// MeshPeer describes one same-tenant device that the caller may connect to directly
// (ADR-0034). GET /v1/mesh/peers is the authenticated source of UserID and CertSerial for
// direct-link policy enforcement and mutual TLS verification.
type MeshPeer struct {
	DeviceID    string          `json:"deviceId"`
	UserID      string          `json:"userId"`
	DNSName     string          `json:"dnsName,omitempty"`
	TunnelIPv4  string          `json:"tunnelIPv4"`
	TunnelIPv6  string          `json:"tunnelIPv6"`
	WGPublicKey string          `json:"wgPublicKey,omitempty"` // base64 Curve25519
	MeshPort    uint16          `json:"meshPort,omitempty"`    // UDP listening port; TLS handshake runs on meshPort+1
	CertSerial  string          `json:"certSerial"`            // decimal serial of the peer's current device certificate
	Candidates  []MeshCandidate `json:"candidates,omitempty"`
}

// MeshPeersResponse is the reply to GET /v1/mesh/peers: the direct-link peers the caller
// may use. Peers is empty when mesh.directLinks is false (ADR-0034).
type MeshPeersResponse struct {
	Peers            []MeshPeer `json:"peers"`
	PollAfterSeconds int        `json:"pollAfterSeconds,omitempty"`
}

// Local user states (ADR-0061).
const (
	LocalUserSetupPending = "setup-pending" // the user has not finished the setup link yet
	LocalUserActive       = "active"
	LocalUserLocked       = "locked" // too many failed sign-ins, for 15 minutes
	LocalUserDisabled     = "disabled"
)

// LocalUser is a tenant-local account with a password and a TOTP authenticator (ADR-0061).
// Secrets are never part of it.
type LocalUser struct {
	ID               string    `json:"id"` // the user's directory id
	Email            string    `json:"email"`
	Name             string    `json:"name,omitempty"`
	PortalRole       string    `json:"portalRole,omitempty"` // "" (no portal access), viewer, policy-editor, admin
	Devices          bool      `json:"devices"`              // may enrol devices; off unless set at creation or later
	AllowedCIDRs     []string  `json:"allowedCidrs,omitempty"`
	AllowedCountries []string  `json:"allowedCountries,omitempty"` // ISO 3166-1 alpha-2; portal only
	Disabled         bool      `json:"disabled"`
	State            string    `json:"state"`
	CreatedAt        time.Time `json:"createdAt"`
	LastLogin        time.Time `json:"lastLogin,omitzero"`
}

// LocalUserRequest creates or changes a local user. Email and Name are used on creation only.
type LocalUserRequest struct {
	Email            string   `json:"email,omitempty"`
	Name             string   `json:"name,omitempty"`
	PortalRole       string   `json:"portalRole"`
	Devices          bool     `json:"devices"`
	AllowedCIDRs     []string `json:"allowedCidrs"`
	AllowedCountries []string `json:"allowedCountries"`
	Disabled         bool     `json:"disabled"`
}

// LocalUserSetup carries the one-time setup link, shown only in this reply.
type LocalUserSetup struct {
	User      LocalUser `json:"user"`
	SetupURL  string    `json:"setupUrl"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// LocalSetupToken names a setup link.
type LocalSetupToken struct {
	Token string `json:"token"`
}

// LocalSetupInfo is what the setup page shows: the seed to add to an authenticator app.
type LocalSetupInfo struct {
	Tenant string `json:"tenant"`
	Email  string `json:"email"`
	Issuer string `json:"issuer"`
	Secret string `json:"secret"` // base32, for manual entry
	URI    string `json:"uri"`    // otpauth:// URI for the QR code
}

// LocalSetupRequest completes a setup link.
type LocalSetupRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
	Code     string `json:"code"`
}

// LocalLoginRequest signs a local user in to the portal.
type LocalLoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Code     string `json:"code"`
}

// LocalLoginResponse carries the 1-hour portal token of a local user.
type LocalLoginResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
	Role      string    `json:"role"`
}
