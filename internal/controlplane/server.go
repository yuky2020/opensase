// Package controlplane implements the OpenSASE Control Plane HTTP API (see pkg/api): tenant
// administration, device enrollment, Policy Snapshot compilation and distribution, the cloud
// decision API, flow collection and the peer feed for Edges.
package controlplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/net/netutil"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/attest"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/pqsession"
	"github.com/yuky2020/opensase/pkg/store"
)

// Defaults.
const (
	DefaultSnapshotTTL = 24 * time.Hour
	DecideTTL          = 300 // seconds
	MaxLongPoll        = 60 * time.Second
	maxBody            = 1 << 20
	maxFlowRecords     = 2000

	DefaultMaxConns      = 4096
	DefaultFlowRetention = 7 * 24 * time.Hour
	// DefaultAuditRetention is how long admin audit entries are kept.
	DefaultAuditRetention = 365 * 24 * time.Hour
	DefaultFlowRate       = 1000 // flow records per device per minute
	// DefaultSignInRate is how many browser sign-ins (OIDC, SAML, local) one source may start
	// per minute.
	DefaultSignInRate = 60
	// maxPendingSignIns is how many started sign-ins a tenant keeps; older ones are dropped.
	maxPendingSignIns = 2000
	DefaultEnrollRate = 30 // enrollment attempts per source IP per minute (ST-05)
	// DefaultAdminAuthRate is how many refused admin credentials one source IP may send per
	// minute before every admin request from it gets 429 (ADR-0062).
	DefaultAdminAuthRate = 20
	// adminTokenAdvised is the super-admin token length below which the Control Plane warns.
	adminTokenAdvised  = 32
	maxLongPollsPerDev = 2

	// DefaultClientReleaseURL is the release download base URL template sent to clients
	// (ADR-0043). "{version}" is replaced by the effective release version.
	DefaultClientReleaseURL = "https://github.com/yuky2020/opensase/releases/download/v{version}/"

	// Per-route deadlines (security review #8). The snapshot long-poll gets wait+10s.
	routeTimeout      = 30 * time.Second
	shortRouteTimeout = 15 * time.Second // enroll, renew, admin
	longPollSlack     = 10 * time.Second

	// edgeSessionTTL is how long an edge's report of a live device session stays valid. The
	// edge reports every peer refresh (10s) and right after each session setup.
	edgeSessionTTL = 2 * time.Minute

	// edgeFlowGrace is how long after the last such report an edge may still deliver flow
	// records of the device. A flow is recorded when it ends, and the connections of a device
	// that left end only when they time out on the edge (up to 5 minutes).
	edgeFlowGrace = 15 * time.Minute
)

// Config configures a Server.
type Config struct {
	Store          *store.Store
	Authority      *pki.Authority
	SigningKey     ed25519.PrivateKey
	SigningKeyID   string
	AdminToken     string // required; compared in constant time
	Edges          []api.EdgeInfo
	ControlURL     string
	SnapshotTTL    time.Duration // default 24h
	MaxConns       int           // concurrent connections, default 4096
	FlowRetention  time.Duration // flow records older than this are deleted, default 7 days
	AuditRetention time.Duration // admin audit entries older than this are deleted, default 365 days
	FlowRate       int           // flow records accepted per device per minute, default 1000
	EnrollRate     int           // enroll attempts (devices + connectors) per source IP per minute, default 30
	SignInRate     int           // browser sign-ins started per source per minute, default 60
	AdminAuthRate  int           // refused admin credentials per source IP per minute, default 20 (ADR-0062)
	PortalDir      string        // if set, the admin portal (static Flutter web build) is served at /admin/
	// Web categories (ADR-0022). CategoriesFile is the cached category archive (UT1
	// blacklists.tar.gz), loaded at start; CategoriesURL, if set, refreshes it every
	// CategoriesRefresh (default 24h). Without a file, categories are not enforced.
	CategoriesFile    string
	CategoriesURL     string
	CategoriesRefresh time.Duration
	// NRDURL and PopularURL are the newly registered domain lists and the popular-site list
	// behind the newly-registered and unknown categories. In NRDURL "{file}" becomes
	// base64("YYYY-MM-DD.zip"). Empty disables that download. OpenSASE ships no list data.
	NRDURL     string
	PopularURL string
	// Country and ASN geolocation databases (ADR-0044). URLs may contain "{month}", replaced
	// with the current UTC YYYY-MM (falling back to the previous month on 404). Empty = off.
	GeoCountryURL string
	GeoASNURL     string
	GeoRefresh    time.Duration
	// Scheduled backups (issue #67, SQLite only): every BackupEvery (default 24h) the leader
	// writes the database and an archive of PKIDir to BackupDir, keeping BackupKeep (default
	// 7) of each. Empty BackupDir: no scheduled backups.
	BackupDir   string
	BackupEvery time.Duration
	BackupKeep  int
	PKIDir      string
	// Attestation of device keys (ADR-0067). AndroidApps are the apps that may hold a device key;
	// without any, attestations are not checked. AttestationStatusURL is Google's list of revoked
	// attestation certificates and AttestationStatusFile its cached copy; with only a file, the
	// operator keeps it current. AttestationRoots overrides the pinned roots (tests).
	AndroidApps           []attest.App
	AttestationRoots      []*x509.Certificate
	AttestationStatusURL  string
	AttestationStatusFile string

	ServerCertNotAfter time.Time        // expiry of the serving certificate, for metrics (issue #73)
	OIDCClient         *http.Client     // optional; default timeout 10s, address policy of OIDCAllowPrivate (issue #17)
	OIDCAllowPrivate   bool             // allow OIDC providers on private, CGNAT and loopback addresses (ADR-0031)
	ListClient         *http.Client     // downloads blocklists (issue #63); default: public addresses only
	ExportAllowPrivate bool             // allow log export to private/CGNAT addresses (ADR-0042)
	ClientReleaseURL   string           // base URL template for client release downloads, "{version}" replaced (ADR-0043)
	Version            string           // Control Plane release version override (tests); default version.Release()
	Logger             *slog.Logger     // default slog.Default()
	Now                func() time.Time // default time.Now
}

// Server is the Control Plane. Create it with New.
type Server struct {
	cfg  Config
	log  *slog.Logger
	now  func() time.Time
	pool atomic.Pointer[x509.CertPool]

	notify   *notifier
	compiled *compiledCache

	decideMu sync.Mutex
	decide   map[string]*decideEntry // tenant ID -> compiled cloud-only decision data

	polls       *pollLimiter
	flowLimit   *rateLimiter
	meshLimit   *rateLimiter
	enrollLimit *rateLimiter  // failed enroll attempts per source IP (ST-05)
	adminLimit  *rateLimiter  // refused admin credentials per source IP (ADR-0062)
	signInLimit *rateLimiter  // browser sign-ins started per source
	hashSlots   chan struct{} // password hashes computed at once (ADR-0061)
	returnLimit *rateLimiter  // refused returns per identity (ADR-0074)
	// supersededLimit bounds the audit entries about returns with a superseded certificate.
	supersededLimit *rateLimiter
	reauthLimit     *rateLimiter // step-up reauth requests per device per hour (ADR-0048)

	cats       atomic.Pointer[catState] // web category list (ADR-0022)
	edgeCats   atomic.Pointer[catState] // cats plus downloaded blocklists, served to Edges (issue #63)
	geo        atomic.Pointer[geoState] // country/ASN geolocation data (ADR-0044)
	lists      *listState
	risk       *riskState
	listClient *http.Client

	obs          *observer                    // metrics (issue #73)
	attest       *attest.Verifier             // nil: attestations are not checked (ADR-0067)
	attestStatus atomic.Pointer[attestStatus] // revoked attestation certificates

	auditOK atomic.Int32 // last audit chain check: 1 ok, 0 broken, -1 not run yet

	oidcMu        sync.Mutex
	oidcProviders map[string]*oidcProviderEntry // key: tenant ID
	oidcClient    *http.Client

	signals       *signalPoller          // state of the event streams (ADR-0066)
	exportShip    *exportShipper         // log export backoff and dropped-counter state (ADR-0042)
	exportGuard   func(netip.Addr) error // test override for destination address guard
	exportRootCAs *x509.CertPool         // test override for webhook system roots
}

// New validates cfg and returns a Server.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil || cfg.Authority == nil {
		return nil, errors.New("controlplane: store and authority are required")
	}
	if len(cfg.SigningKey) != ed25519.PrivateKeySize || cfg.SigningKeyID == "" {
		return nil, errors.New("controlplane: snapshot signing key is required")
	}
	if len(cfg.AdminToken) < 16 {
		return nil, errors.New("controlplane: admin token must be at least 16 characters")
	}
	if cfg.SnapshotTTL <= 0 {
		cfg.SnapshotTTL = DefaultSnapshotTTL
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = DefaultMaxConns
	}
	if cfg.AuditRetention <= 0 {
		cfg.AuditRetention = DefaultAuditRetention
	}
	if cfg.FlowRetention <= 0 {
		cfg.FlowRetention = DefaultFlowRetention
	}
	if cfg.EnrollRate <= 0 {
		cfg.EnrollRate = DefaultEnrollRate
	}
	if cfg.SignInRate <= 0 {
		cfg.SignInRate = DefaultSignInRate
	}
	if cfg.AdminAuthRate <= 0 {
		cfg.AdminAuthRate = DefaultAdminAuthRate
	}
	if cfg.FlowRate <= 0 {
		cfg.FlowRate = DefaultFlowRate
	}
	if cfg.ClientReleaseURL == "" {
		cfg.ClientReleaseURL = DefaultClientReleaseURL
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Server{
		cfg:           cfg,
		log:           cfg.Logger,
		now:           cfg.Now,
		notify:        newNotifier(),
		compiled:      newCompiledCache(),
		decide:        map[string]*decideEntry{},
		polls:         newPollLimiter(maxLongPollsPerDev),
		oidcProviders: make(map[string]*oidcProviderEntry),
		exportShip:    newExportShipper(),
		signals:       newSignalPoller(),
		hashSlots:     make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2)),
	}
	if cfg.OIDCClient != nil {
		s.oidcClient = cfg.OIDCClient
	} else {
		s.oidcClient = newOIDCClient(cfg.OIDCAllowPrivate)
	}
	s.flowLimit = newRateLimiter(cfg.FlowRate, time.Minute, cfg.Now)
	s.meshLimit = newRateLimiter(30, time.Minute, cfg.Now)
	s.enrollLimit = newRateLimiter(cfg.EnrollRate, time.Minute, cfg.Now)
	s.signInLimit = newRateLimiter(cfg.SignInRate, time.Minute, cfg.Now)
	s.adminLimit = newRateLimiter(cfg.AdminAuthRate, time.Minute, cfg.Now)
	if len(cfg.AdminToken) < adminTokenAdvised {
		s.log.Warn("the super-admin token is short; use at least 32 random characters (openssl rand -base64 32)", "length", len(cfg.AdminToken))
	}
	s.reauthLimit = newRateLimiter(reauthRateLimit, reauthRateWindow, cfg.Now)
	s.returnLimit = newRateLimiter(returnRateLimit, returnRateWindow, cfg.Now)
	s.supersededLimit = newRateLimiter(1, returnAlertEvery, cfg.Now)
	s.pool.Store(cfg.Authority.ClientCAPool())
	// Secrets in the database (OIDC and SAML, log export) are sealed with the installation
	// key, like CA keys and TOTP seeds (ADR-0062).
	cfg.Store.UseSealer(cfg.Authority)
	var err error
	if s.attest, err = s.newAttestVerifier(); err != nil {
		return nil, err
	}
	s.auditOK.Store(-1)
	s.lists = newListState()
	s.risk = newRiskState()
	s.listClient = cfg.ListClient
	if s.listClient == nil {
		s.listClient = publicListClient()
	}
	s.initMetrics()
	return s, nil
}

// TLSConfig returns the PQ-hardened server TLS config. Client certificates are optional at
// the TLS layer (VerifyClientCertIfGiven) and enforced per route, so browsers without a
// certificate can load /admin/ and call /v1/admin with the Bearer token. A client that asks to
// return with an expired certificate gets returnTLSConfig instead (ADR-0074).
func (s *Server) TLSConfig(cert tls.Certificate) *tls.Config {
	base := pqsession.Harden(&tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		// A resumed session would stand in for a new signature by the device key.
		SessionTicketsDisabled: true,
		NextProtos:             []string{"h2", "http/1.1"},
	})
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if returning(hello) {
			return returnTLSConfig(cert), nil
		}
		c := base.Clone()
		c.GetConfigForClient = nil
		c.ClientCAs = s.pool.Load()
		return c, nil
	}
	return base
}

// Handler returns the HTTP handler with every route of pkg/api.
func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	r.Use(s.logRequests, s.requirePQ, deadline(routeTimeout))
	short := deadline(shortRouteTimeout)

	r.With(short, s.limitEnroll).Post("/v1/enroll", s.handleEnroll)
	if s.attest != nil { // ADR-0067; else 404, which tells clients to go without
		r.With(short, s.limitEnroll).Post("/v1/enroll/challenge", s.handleEnrollChallenge)
		r.With(short, s.requireRole(roleDevice|roleRenewal)).Post("/v1/renew/challenge", s.handleRenewChallenge)
	}
	r.Get("/v1/pki/ca", s.handlePKI)
	r.With(s.limitSignInStart).Get("/v1/auth/oidc/{tenant}/login", s.handleOIDCLogin)
	r.Get("/v1/auth/oidc/callback", s.handleOIDCCallback)
	r.With(s.limitEnroll, s.limitSignInStart).Get("/v1/enroll/oidc/{tenant}/start", s.handleEnrollOIDCStart)
	r.With(s.limitEnroll, s.limitSignInStart).Get("/v1/device/reauth/start", s.handleDeviceReauthStart)
	r.Get("/v1/device/reauth/callback", s.handleDeviceReauthCallback)
	// Local users (ADR-0061): failures count towards the per-address limit.
	r.With(short, s.limitEnroll).Post("/v1/auth/local/{tenant}/login", s.handleLocalLogin)
	r.With(short, s.limitEnroll).Post("/v1/auth/local/setup/info", s.handleLocalSetupInfo)
	r.With(short, s.limitEnroll).Post("/v1/auth/local/setup", s.handleLocalSetup)
	r.With(s.limitEnroll, s.limitSignInStart).Get("/v1/enroll/local/{tenant}/start", s.handleEnrollLocalStart)
	r.With(short, s.limitEnroll).Post("/v1/enroll/local/{tenant}", s.handleEnrollLocal)
	r.Get("/v1/auth/saml/{tenant}/metadata", s.handleSAMLMetadata)
	r.With(s.limitEnroll, s.limitSignInStart).Get("/v1/auth/saml/{tenant}/login", s.handleSAMLLogin)
	r.With(s.limitEnroll).Post("/v1/auth/saml/{tenant}/acs", s.handleSAMLACS)
	r.With(s.limitEnroll, s.limitSignInStart).Get("/v1/enroll/saml/{tenant}/start", s.handleEnrollSAMLStart)
	r.Route("/scim/v2/{tenant}", s.scimRoutes) // issue #68

	r.Group(func(r chi.Router) {
		r.Use(s.requireDevice)
		r.Get("/v1/snapshot", s.handleSnapshot) // sets its own deadline (wait + 10s)
		r.Get("/v1/self/rules", s.handleGetSelfRules)
		r.Get("/v1/edges", s.handleDeviceEdges)
		r.Put("/v1/self/rules", s.handleSelfRules)
		r.Post("/v1/mesh/candidates", s.handleMeshCandidates)
		r.Get("/v1/mesh/peers", s.handleMeshPeers)
		r.With(short).Post("/v1/device/reauth", s.handleDeviceReauth)
		r.With(short).Post("/v1/site/active", s.handleSiteActive)
		r.With(short).Post("/v1/update-status", s.handleClientUpdateStatus)
	})
	// The superseded certificate of the last renewal is accepted here only (lost response).
	r.With(short, s.requireRole(roleDevice|roleRenewal)).Post("/v1/renew", s.handleRenew)
	// Certificates that have expired (ADR-0074): only on a connection opened for a return.
	r.Group(func(r chi.Router) {
		r.Use(short, s.requireReturning)
		r.Post("/v1/device/return", s.handleDeviceReturn)
		r.Post("/v1/device/return/sign-in", s.handleReturnSignIn)
		if s.attest != nil {
			r.Post("/v1/device/return/challenge", s.handleReturnChallenge)
		}
		r.Post("/v1/connector/return", s.handleConnectorReturn)
		r.Post("/v1/isolation/return", s.handleIsolationReturn)
	})
	r.Group(func(r chi.Router) {
		r.Use(s.requireDeviceOrEdge)
		r.Post("/v1/decide", s.handleDecide)
		r.Post("/v1/flows", s.handleFlows)
		r.Post("/v1/posture", s.handlePosture)
	})
	// Connectors (ADR-0013). Connector certificates are accepted on these routes only.
	r.With(short, s.limitEnroll).Post("/v1/connector/enroll", s.handleConnectorEnroll)
	r.With(s.requireRole(roleConnector)).Get("/v1/connector/config", s.handleConnectorConfig) // own deadline
	r.With(short, s.requireRole(roleConnector|roleRenewal)).Post("/v1/connector/renew", s.handleConnectorRenew)
	// Isolation nodes (ADR-0059). Node certificates are accepted on these routes only.
	r.With(short, s.limitEnroll).Post("/v1/isolation/enroll", s.handleIsolationEnroll)
	r.With(s.requireRole(roleIsolationNode)).Get("/v1/isolation/config", s.handleIsolationConfig) // own deadline
	r.With(short, s.requireRole(roleIsolationNode|roleRenewal)).Post("/v1/isolation/renew", s.handleIsolationRenew)
	r.Group(func(r chi.Router) {
		r.Use(s.requireEdge)
		r.Get("/v1/edge/peers", s.handleEdgePeers)
		// The Edge reports the devices with a live session, so that /v1/decide?device= and
		// /v1/flows from that edge are scoped to them (review #9), and its live connectors.
		r.Post("/v1/edge/sessions", s.handleEdgeSessions)
		r.With(short).Post("/v1/edge/inspection-ca", s.handleInspectionCA)
		r.Get("/v1/edge/categories", s.handleEdgeCategories)
		r.Get("/v1/edge/geo", s.handleEdgeGeo)
		r.Get("/v1/edge/dlp-datasets", s.handleEdgeDatasets)
	})
	r.Route("/v1/admin", func(r chi.Router) {
		r.Use(short, s.requireAdmin, s.auditAdmin)
		r.Get("/whoami", s.handleWhoami)
		r.Get("/info", s.handleAdminInfo)
		r.Get("/saas/catalog", s.handleSaaSCatalog)
		r.Get("/categories", s.handleCategories)
		r.Get("/blocklists", s.handleBlocklists)
		r.Get("/tenants", s.handleListTenants) // filtered to the caller's tenant
		r.Group(func(r chi.Router) {
			r.Use(requireSuper)
			r.Post("/tenants", s.handleCreateTenant)
			// Edge registry (review #9): infrastructure, super-admin only.
			r.Post("/edges", s.handleCreateEdge)
			r.Get("/edges", s.handleListEdges)
			r.Post("/edges/{e}/revoke", s.handleRevokeEdge)
			r.Get("/edges/{e}/egress", s.handleGetEdgeEgress)
			r.Put("/edges/{e}/egress", s.handlePutEdgeEgress)
			// Isolation nodes (ADR-0059): infrastructure, super-admin only.
			r.Post("/isolation-nodes", s.handleCreateIsolationNode)
			r.Get("/isolation-nodes", s.handleListIsolationNodes)
			r.Post("/isolation-nodes/{n}/revoke", s.handleRevokeIsolationNode)
			r.Post("/isolation-nodes/{n}/readmit", s.handleReadmitIsolationNode)
			r.Get("/audit", s.handleListAudit)
			r.Get("/audit/verify", s.handleVerifyAudit)
			r.Get("/status", s.handleAdminStatus)
		})
		r.Route("/tenants/{t}", func(r chi.Router) {
			r.Use(requireTenantScope, requireTenantRole)
			r.Get("/users", s.handleListUsers)
			r.Post("/users", s.handleCreateUser)
			r.Post("/users/{u}/export", s.handleExportUser) // admin role only (roleAllows); audited
			r.Delete("/users/{u}", s.handleEraseUser)
			r.Get("/local-users", s.handleListLocalUsers)
			r.Post("/local-users", s.handleCreateLocalUser)
			r.Get("/local-users/{id}", s.handleGetLocalUser)
			r.Put("/local-users/{id}", s.handleUpdateLocalUser)
			r.Delete("/local-users/{id}", s.handleDeleteLocalUser)
			r.Post("/local-users/{id}/reset", s.handleResetLocalUser)
			r.Post("/local-users/{id}/sign-out", s.handleSignOutLocalUser)
			r.Post("/connectors", s.handleCreateConnector)
			r.Get("/connectors", s.handleListConnectors)
			r.Post("/scim-token", s.handleCreateSCIMToken) // admin role only (roleAllows)
			r.Post("/connectors/{c}/revoke", s.handleRevokeConnector)
			r.Post("/connectors/{c}/readmit", s.handleReadmitConnector)
			r.Post("/provisioning-keys", s.handleCreateKey)
			r.Put("/policy", s.handlePutPolicy)
			r.Get("/policy", s.handleGetPolicy)
			r.Get("/isolation", s.handleIsolationStatus) // read only: every role
			r.Post("/policy-test", s.handlePolicyTest)   // read only: every role (roleAllows)
			r.Get("/flows", s.handleListFlows)
			r.Get("/experience", s.handleExperience)
			r.Get("/devices", s.handleListDevices)
			r.Get("/devices/{d}/posture", s.handleGetDevicePosture)
			r.Post("/devices/{d}/revoke", s.handleRevokeDevice)
			r.Post("/devices/{d}/readmit", s.handleReadmitDevice)
			r.Get("/device-return", s.handleGetDeviceReturn)
			r.Put("/device-return", s.handlePutDeviceReturn)
			r.Get("/devices/{d}/routes", s.handleGetDeviceRoutes)
			r.Put("/devices/{d}/routes", s.handlePutDeviceRoutes)
			r.Get("/sites", s.handleListSites)
			r.Post("/sites", s.handleCreateSite)
			r.Get("/sites/{id}", s.handleGetSite)
			r.Put("/sites/{id}", s.handlePutSite)
			r.Delete("/sites/{id}", s.handleDeleteSite)
			r.Post("/admin-tokens", s.handleCreateAdminToken)
			r.Get("/admin-tokens", s.handleListAdminTokens)
			r.Post("/admin-tokens/{id}/revoke", s.handleRevokeAdminToken)
			r.Get("/audit", s.handleListAudit)
			r.Get("/inspection-ca", s.handleGetInspectionRoot)
			r.Put("/dlp-datasets/{name}", s.handlePutDataset)
			r.Get("/dlp-datasets", s.handleListDatasets)
			r.Delete("/dlp-datasets/{name}", s.handleDeleteDataset)
			r.Get("/oidc", s.handleGetTenantOIDC)
			r.Put("/oidc", s.handlePutTenantOIDC)
			r.Delete("/oidc", s.handleDeleteTenantOIDC)
			r.Get("/signals", s.handleGetSignals)
			r.Put("/signals", s.handlePutSignals)
			r.Delete("/signals", s.handleDeleteSignals)
			r.Get("/signals/events", s.handleListSignalEvents)
			r.Get("/saml", s.handleGetTenantSAML)
			r.Put("/saml", s.handlePutTenantSAML)
			r.Delete("/saml", s.handleDeleteTenantSAML)
			r.Post("/saml/test", s.handleTestTenantSAML)
			r.Get("/retention", s.handleGetTenantRetention)
			r.Put("/retention", s.handlePutTenantRetention)
			r.Get("/client-updates", s.handleGetTenantClientUpdates)
			r.Put("/client-updates", s.handlePutTenantClientUpdates)
			r.Get("/client-updates/devices", s.handleListClientUpdateDevices)
			r.Post("/client-updates/requests", s.handleCreateClientUpdateRequests)
			r.Delete("/client-updates/requests/{id}", s.handleCancelClientUpdateRequest)
			r.Get("/egress", s.handleGetTenantEgress)
			r.Get("/edge-features", s.handleGetEdgeFeatures)
			r.Get("/exports", s.handleListExports)
			r.Post("/exports", s.handleCreateExport)
			r.Get("/exports/{id}", s.handleGetExport)
			r.Put("/exports/{id}", s.handleUpdateExport)
			r.Delete("/exports/{id}", s.handleDeleteExport)
			r.Post("/exports/{id}/test", s.handleTestExport)
		})
	})
	if s.cfg.PortalDir != "" {
		r.Get("/admin", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/admin/", http.StatusMovedPermanently)
		})
		r.Handle("/admin/*", portalHandler(s.cfg.PortalDir))
	}
	return r
}

// deadline sets the read and write deadlines of a request (security review #8). Inner
// middleware or handlers may set a different one; the last call wins.
func deadline(d time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			setDeadline(w, d)
			next.ServeHTTP(w, r)
		})
	}
}

func setDeadline(w http.ResponseWriter, d time.Duration) {
	rc := http.NewResponseController(w)
	t := time.Now().Add(d)
	_ = rc.SetReadDeadline(t)
	_ = rc.SetWriteDeadline(t)
}

// Run serves until ctx is cancelled, with background snapshot and flow maintenance.
func (s *Server) Run(ctx context.Context, addr string, cert tls.Certificate) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln, cert)
}

// Serve is Run on an existing listener. At most Config.MaxConns connections are served at
// once; further connections wait in the accept queue.
func (s *Server) Serve(ctx context.Context, ln net.Listener, cert tls.Certificate) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		TLSConfig:         s.TLSConfig(cert),
		ReadHeaderTimeout: 10 * time.Second,
		// Covers reading each request; long-polls extend it per request (deadline middleware).
		ReadTimeout: routeTimeout,
		IdleTimeout: 120 * time.Second,
		BaseContext: func(net.Listener) context.Context { return ctx },
		ErrorLog:    slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	n, err := s.cfg.Store.SealLegacySecrets(ctx)
	if err != nil {
		return fmt.Errorf("seal stored secrets: %w", err)
	}
	if n > 0 {
		s.log.Info("sealed stored secrets that were in plain text", "count", n)
		if err := s.cfg.Store.TruncateWAL(ctx); err != nil {
			s.log.Warn("the write-ahead log can still hold the plain-text secrets until it is overwritten", "err", err)
		}
	}
	go s.maintain(ctx)
	go s.refreshCAs(ctx)
	go s.backupLoop(ctx)
	go s.cfg.Store.KeepLeadership(ctx, func(leader bool) { s.log.Info("leadership changed", "leader", leader) })
	go s.cfg.Store.Subscribe(ctx, s.notify.notify, s.notify.notifyAll)
	go s.categoriesLoop(ctx)
	go s.geoLoop(ctx)
	go s.attestStatusLoop(ctx)
	go s.listsLoop(ctx)
	go s.riskLoop(ctx)
	go s.exportLoop(ctx)
	go s.samlMetadataLoop(ctx)
	go s.signalsLoop(ctx)
	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(netutil.LimitListener(ln, s.cfg.MaxConns), "", "") }()
	s.log.Info("control plane listening", "addr", ln.Addr().String(), "kex", "X25519MLKEM768", "maxConns", s.cfg.MaxConns)
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	case err := <-errc:
		return err
	}
}

// refreshCAs loads tenant CAs created by other Control Plane replicas into the client CA
// pool, so their devices can connect here within caRefreshInterval (issue #66).
func (s *Server) refreshCAs(ctx context.Context) {
	t := time.NewTicker(caRefreshInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := s.cfg.Authority.Refresh(ctx); err != nil {
			if ctx.Err() == nil {
				s.log.Warn("tenant CA refresh failed", "err", err)
			}
			continue
		}
		s.pool.Store(s.cfg.Authority.ClientCAPool())
	}
}

const (
	caRefreshInterval = 30 * time.Second
	expiredTokenKeep  = 7 * 24 * time.Hour // expired admin tokens stay listed this long
)

// maintain re-signs snapshots before they expire and prunes old versions.
func (s *Server) maintain(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		if s.cfg.Store.IsLeader() {
			s.singletonJobs(ctx)
		}
		s.flowLimit.prune()
		s.meshLimit.prune()
		s.enrollLimit.prune()
		s.adminLimit.prune()
		s.signInLimit.prune()
		s.reauthLimit.prune()
		s.returnLimit.prune()
		s.supersededLimit.prune()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// singletonJobs run on one Control Plane replica, the leader (ADR-0033).
func (s *Server) singletonJobs(ctx context.Context) {
	if err := s.refreshExpiring(ctx); err != nil && ctx.Err() == nil {
		s.log.Warn("snapshot refresh failed", "err", err)
	}
	if err := s.cfg.Store.PruneSnapshots(ctx, 5); err != nil && ctx.Err() == nil {
		s.log.Warn("snapshot prune failed", "err", err)
	}
	if n, err := s.cfg.Store.DeleteExpiredFlows(ctx, s.now(), s.cfg.FlowRetention); err != nil && ctx.Err() == nil {
		s.log.Warn("flow retention failed", "err", err)
	} else if n > 0 {
		s.log.Info("old flow records deleted", "count", n, "retention", s.cfg.FlowRetention)
	}
	if n, err := s.cfg.Store.DeleteExpiredExperience(ctx, s.now(), s.cfg.FlowRetention); err != nil && ctx.Err() == nil {
		s.log.Warn("experience retention failed", "err", err)
	} else if n > 0 {
		s.log.Info("old experience samples deleted", "count", n, "retention", s.cfg.FlowRetention)
	}
	if _, err := s.cfg.Store.DeleteAuditBefore(ctx, s.now().Add(-s.cfg.AuditRetention)); err != nil && ctx.Err() == nil {
		s.log.Warn("audit retention failed", "err", err)
	}
	if _, err := s.cfg.Store.DeleteExpiredMeshCandidates(ctx, s.now()); err != nil && ctx.Err() == nil {
		s.log.Warn("mesh candidate retention failed", "err", err)
	}
	if _, err := s.cfg.Store.DeleteExpiredClientUpdateRequests(ctx, s.now()); err != nil && ctx.Err() == nil {
		s.log.Warn("client update request retention failed", "err", err)
	}
	if _, err := s.cfg.Store.DeleteExpiredSAMLRequests(ctx, s.now()); err != nil && ctx.Err() == nil {
		s.log.Warn("saml request retention failed", "err", err)
	}
	if _, err := s.cfg.Store.DeleteSignalEventsBefore(ctx, s.now().Add(-signalKeep)); err != nil && ctx.Err() == nil {
		s.log.Warn("security event retention failed", "err", err)
	}
	if _, err := s.cfg.Store.DeleteExpiredReauthRequests(ctx, s.now()); err != nil && ctx.Err() == nil {
		s.log.Warn("reauth request retention failed", "err", err)
	}
	if err := s.cfg.Store.DeleteStaleReturns(ctx, s.now()); err != nil && ctx.Err() == nil {
		s.log.Warn("device return retention failed", "err", err)
	}
	if _, err := s.cfg.Store.DeleteAdminTokensExpiredBefore(ctx, s.now().Add(-expiredTokenKeep)); err != nil && ctx.Err() == nil {
		s.log.Warn("admin token retention failed", "err", err)
	}
	s.logAuditHead(ctx)
}

func (s *Server) signingKeys() []api.SigningKey {
	return []api.SigningKey{{
		KeyID:     s.cfg.SigningKeyID,
		Algorithm: "ed25519",
		PublicKey: s.cfg.SigningKey.Public().(ed25519.PublicKey),
	}}
}

func (s *Server) handlePKI(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, api.PKIBundle{CAPEM: string(s.cfg.Authority.BundlePEM()), SnapshotKeys: s.signingKeys()})
}

// --- helpers ---

type errorBody struct {
	Error string `json:"error"`
	Field string `json:"field,omitempty"` // policy.ValidationError field, for 400s on policy input
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, errorBody{Error: msg})
}

// writeValidationErr writes a 400, including the offending field of a policy.ValidationError.
func writeValidationErr(w http.ResponseWriter, err error) {
	body := errorBody{Error: err.Error()}
	var ve *policy.ValidationError
	if errors.As(err, &ve) {
		body.Field = ve.Field
	}
	writeJSON(w, http.StatusBadRequest, body)
}

// decodeJSON decodes exactly one JSON object. A body of `null` is refused: it would decode
// to the zero value and, on PUT policy, silently wipe the tenant policy. So is trailing data.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeJSONLimit(w, r, v, maxBody)
}

func decodeJSONLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	if t := bytes.TrimSpace(b); len(t) == 0 || t[0] != '{' {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: a JSON object is required")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	if dec.More() {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: trailing data")
		return false
	}
	return true
}

func (s *Server) internalErr(w http.ResponseWriter, r *http.Request, msg string, err error) {
	s.log.ErrorContext(r.Context(), msg, "err", err, "path", r.URL.Path)
	writeErr(w, http.StatusInternalServerError, "internal error")
}
