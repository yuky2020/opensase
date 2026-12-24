// Command opensasectl is the OpenSASE admin CLI.
//
//	opensasectl [global flags] <command> [flags]
//
// Commands:
//
//	pki init         create a dev PKI directory (root CA, server certs, keys, edges.json)
//	pki export-ca    print the CA bundle published by the Control Plane
//	bootstrap        create a tenant, a user and a provisioning key; print the key
//	policy set       PUT the tenant policy from a JSON file
//	policy get       print the tenant policy
//	policy history   list kept versions of the tenant policy (ADR-0071)
//	policy diff      compare two versions of the tenant policy
//	policy restore   restore an earlier version of the tenant policy
//	policy pending   show the policy change waiting for confirmation (ADR-0072)
//	policy confirm   confirm a waiting policy change so it is not undone
//	policy revert    undo a waiting policy change now
//	flows            list recent flow records of a tenant
//	mcp              list the MCP servers and tools that AI agents used (ADR-0069)
//	devices          list devices of a tenant
//	revoke           revoke a device
//	user export      export all data stored for a user as JSON (ADR-0036)
//	user erase       permanently delete a user and all their data (ADR-0036)
//	device-routes get print authorized CIDRs for a device
//	device-routes set authorize CIDRs for a device (empty set clears)
//	site list        list branch sites of a tenant (ADR-0041)
//	site add         create a branch site
//	site get         print a branch site and its connector status
//	site set         update a branch site's name, subnets, mode or connectors
//	site rm          delete a branch site (connectors stay enrolled)
//	edge add         register a Edge ID (its certificate is refused until then)
//	edge list        list registered edges
//	edge revoke      revoke an edge (permanent)
//	egress get       print dedicated egress addresses assigned on an Edge (ADR-0045)
//	egress set       assign dedicated egress address(es) to a tenant on an Edge
//	egress rm        remove a tenant's dedicated egress assignment on an Edge
//	egress tenant    list a tenant's egress addresses across every usable Edge
//	connector add    create a Connector; print its ID and one-time provisioning key
//	connector list   list Connectors of a tenant
//	connector revoke revoke a Connector (Edges drop it at the next peer sync)
//	app set          replace the tenant's private apps (ZTNA) from a JSON file
//	app list         list the tenant's private apps
//	categories       list the web categories (UT1) the Control Plane loaded
//	inspection-ca    download the tenant's web inspection root (ADR-0018)
//	oidc get         print tenant OIDC configuration
//	oidc set         configure OIDC sign-in for a tenant
//	oidc delete      remove tenant OIDC configuration
//	signals get      print tenant event stream configuration and status
//	signals set      configure an identity provider event stream for a tenant
//	signals delete   remove tenant event stream configuration
//	signals events   list security events received from the identity provider
//	saml get         print tenant SAML 2.0 configuration (ADR-0047)
//	saml set         configure SAML 2.0 sign-in for a tenant
//	saml delete      remove tenant SAML 2.0 configuration
//	retention get    print tenant data retention settings
//	retention set    configure tenant data retention (0 = Control Plane default)
//	client-updates get      print tenant client update settings (ADR-0043)
//	client-updates set      configure tenant recommended client version and auto-update window
//	client-updates devices  list devices with their client version and update state (ADR-0065)
//	client-updates request  request a client update on chosen devices
//	client-updates cancel   cancel an open client update request
//	export list      list log export destinations of a tenant (ADR-0042)
//	export add       add a log export destination (syslog or webhook)
//	export rm        remove a log export destination
//	export test      send a test event to a log export destination
//	pq-check         TLS handshake check: prints the negotiated key exchange
//
// Global flags default to $OPENSASE_URL, $OPENSASE_CA and $OPENSASE_ADMIN_TOKEN. Secrets
// never need to be on the command line: the admin token comes from $OPENSASE_ADMIN_TOKEN
// or -token-file (a 0600 file); bootstrap and connector add print provisioning keys on stdout
// only (connector add can also write the key to a 0600 file with -key-out).
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/pqsession"
	"github.com/yuky2020/opensase/pkg/store"
)

type globals struct {
	url, ca, token string
	timeout        time.Duration
	expectEdge     string // pq-check: expect an edge identity instead of the Control Plane
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	var g globals
	fs := flag.NewFlagSet("opensasectl", flag.ExitOnError)
	fs.StringVar(&g.url, "url", envOr("OPENSASE_URL", "https://localhost:9443"), "Control Plane URL ($OPENSASE_URL)")
	fs.StringVar(&g.ca, "ca", envOr("OPENSASE_CA", "deploy/dev/pki/root.crt"), "root CA PEM ($OPENSASE_CA)")
	fs.StringVar(&g.token, "token", "", "admin token; visible in ps, prefer $OPENSASE_ADMIN_TOKEN or -token-file")
	tokenFile := fs.String("token-file", "", "file holding the admin token (mode 0600)")
	fs.DurationVar(&g.timeout, "timeout", 15*time.Second, "request timeout")
	fs.Usage = usage(fs)
	_ = fs.Parse(os.Args[1:])
	if g.token != "" {
		fmt.Fprintln(os.Stderr, "opensasectl: warning: -token exposes the admin token in the process list; use $OPENSASE_ADMIN_TOKEN or -token-file")
	}
	if g.token == "" && *tokenFile != "" {
		t, err := readSecretFile(*tokenFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "opensasectl:", err)
			os.Exit(1)
		}
		g.token = t
	}
	if g.token == "" {
		g.token = os.Getenv("OPENSASE_ADMIN_TOKEN")
	}
	args := fs.Args()
	if len(args) == 0 {
		fs.Usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), g.timeout)
	defer cancel()
	if err := dispatch(ctx, &g, args); err != nil {
		fmt.Fprintln(os.Stderr, "opensasectl:", err)
		os.Exit(1)
	}
}

func usage(fs *flag.FlagSet) func() {
	return func() {
		fmt.Fprint(os.Stderr, `usage: opensasectl [global flags] <command> [flags]

commands:
  pki init -dir DIR [-edge-id ID] [-session-url URL] [-wg-endpoint HOST:PORT] [-broker-addr HOST:PORT] [-backbone-endpoint HOST:PORT] [-region R]
  pki export-ca [-o FILE]
  bootstrap -tenant ID [-tenant-name N] -user-id ID -email E [-name N] [-max-uses N] [-valid-for DUR] [-control-url URL]
  policy set -tenant ID -f FILE [-note TEXT] [-confirm-within DUR]
  policy get -tenant ID
  policy history -tenant ID [-limit N] [-json]
  policy diff -tenant ID [-from N] [-to N] [-json]
  policy restore -tenant ID -version N [-note TEXT] [-confirm-within DUR] [-yes]
  policy pending -tenant ID [-json]
  policy confirm -tenant ID [-version N]
  policy revert -tenant ID [-version N]
  flows -tenant ID [-limit N] [-json]
  mcp -tenant ID
  devices -tenant ID
  revoke -tenant ID -device ID
  user export -tenant ID -user ID [-out FILE]
  user erase -tenant ID -user ID -yes
  device-routes get -tenant ID -device ID
  device-routes set -tenant ID -device ID [-cidr C ...]   (empty set clears)
  site list -tenant ID [-json]
  site add -tenant ID -name N -subnets A,B -mode nat|routed [-connectors D1,D2]
  site get -tenant ID -id ID [-json]
  site set -tenant ID -id ID [-name N] [-subnets A,B] [-mode nat|routed] [-connectors D1,D2]
  site rm -tenant ID -id ID
  edge add -id ID [-tenant T] | edge list | edge revoke -id ID
  isolation-nodes add -name N -edges E1[,E2] | isolation-nodes list | isolation-nodes revoke -id ID   (super-admin; ADR-0059)
  egress get -edge ID [-json]
  egress set -edge ID -tenant T -addresses A[,B]
  egress rm -edge ID -tenant T
  egress tenant -tenant T [-json]
  connector add -tenant ID -name N [-group G] [-key-out FILE]
  connector list -tenant ID
  connector revoke -tenant ID -id C
  app set -tenant ID -file apps.json      ([]api.TenantPrivateApp; replaces privateApps)
  app list -tenant ID
  admin-token add -tenant ID -name N [-role admin|policy-editor|viewer] [-valid-for DUR] [-token-out FILE]
  admin-token list -tenant ID
  admin-token revoke -tenant ID -id ID
  whoami
  audit [-tenant ID] [-limit N] [-json]   (without -tenant: every tenant, super-admin only)
  audit verify [-id N -hash H]            (check the audit hash chain; with -id/-hash also a head published earlier)
  info                                    (pinned control URL for enrollment, version)
  dlp-dataset put -tenant ID -name N -kind values|document|records -file F [-file F2...]   (values: one per line; records: CSV; ADR-0029)
  dlp-dataset list -tenant ID | dlp-dataset delete -tenant ID -name N
  oidc get -tenant ID [-json]
  oidc set -tenant ID -issuer URL -client-id ID [-client-secret-file FILE] -group G=ROLE...
  oidc delete -tenant ID
  signals get -tenant ID [-json]
  signals set -tenant ID -issuer URL -client-id ID [-client-secret-file FILE] [-stream-id ID] [-token-url URL] [-match-email]
  signals delete -tenant ID
  signals events -tenant ID [-limit N] [-before ID] [-json]
  saml get -tenant ID [-json]
  saml set -tenant ID (-metadata-file FILE | -metadata-url URL) -group-attribute ATTR -group-role G=ROLE...
  saml delete -tenant ID
  local-user add -tenant ID -email E [-name N] [-role admin|policy-editor|viewer] [-devices] [-cidrs A,B] [-countries IT,FR]
  local-user list -tenant ID [-json]
  local-user set -tenant ID -id ID [-role R|none] [-devices=true|false] [-cidrs A,B] [-countries IT,FR] [-disabled=true|false]
  local-user reset -tenant ID -id ID
  local-user rm -tenant ID -id ID
  retention get -tenant ID [-json]
  retention set -tenant ID [-flows N] [-experience N]   (0 = Control Plane default, 1-365 days; ADR-0039)
  client-updates get -tenant ID [-json]
  client-updates set -tenant ID [-version V] [-auto-update off|HH:MM-HH:MM]   ("" = Control Plane version; ADR-0043)
  client-updates devices -tenant ID [-json]
  client-updates request -tenant ID -device ID[,ID...] [-version V]
  client-updates cancel -tenant ID -id ID
  export list -tenant ID [-json]
  export add -tenant ID -name N -kind syslog|webhook -streams flows,audit [-address host:port] [-ca-file PEM] [-url URL] [-authorization-file F] [-signing-secret-file F] [-disabled]
  export rm -tenant ID -id ID
  export test -tenant ID -id ID
  categories [-json]                      (web category list loaded by the Control Plane, ADR-0022)
  inspection-ca -tenant ID [-o FILE]      (web inspection root to install on devices, ADR-0018)
  pq-check [-edge-id ID]
  store backup -db FILE.db -o OUT.db       (consistent copy of a SQLite database, also while the Control Plane runs)
  store rotate-kek -db DSN -kek OLD -new-kek NEW   (re-seal every stored secret with a new installation key; Control Planes stopped)
  store restore -from BACKUP.db -to FILE.db (check a backup and restore it; stop the Control Plane first)
  store migrate -from FILE.db [-to URL]   (copy a stopped SQLite Control Plane to PostgreSQL, ADR-0033;
                                           URL defaults to $OPENSASE_DB so the password stays off the command line)

global flags:
`)
		fs.PrintDefaults()
	}
}

func dispatch(ctx context.Context, g *globals, args []string) error {
	cmd, rest := args[0], args[1:]
	if (cmd == "pki" || cmd == "policy" || cmd == "edge" || cmd == "connector" || cmd == "app" || cmd == "admin-token" || cmd == "device-routes" || cmd == "store" || cmd == "user") && len(rest) > 0 {
		cmd, rest = cmd+" "+rest[0], rest[1:]
	}
	switch cmd {
	case "pki init":
		return pkiInit(rest)
	case "pki export-ca":
		return exportCA(ctx, g, rest)
	case "bootstrap":
		return bootstrap(ctx, g, rest)
	case "policy set":
		return policySet(ctx, g, rest)
	case "policy get":
		return policyGet(ctx, g, rest)
	case "policy history":
		return policyHistory(ctx, g, rest, os.Stdout, os.Stderr)
	case "policy diff":
		return policyDiff(ctx, g, rest, os.Stdout, os.Stderr)
	case "policy restore":
		return policyRestore(ctx, g, rest, os.Stdout, os.Stderr)
	case "policy pending":
		return policyPending(ctx, g, rest, os.Stdout, os.Stderr)
	case "policy confirm":
		return policyConfirm(ctx, g, rest, os.Stdout, os.Stderr)
	case "policy revert":
		return policyRevert(ctx, g, rest, os.Stdout, os.Stderr)
	case "flows":
		return flows(ctx, g, rest)
	case "mcp":
		return mcpCmd(ctx, g, rest, os.Stdout)
	case "devices":
		return devices(ctx, g, rest)
	case "revoke":
		return revoke(ctx, g, rest)
	case "user export":
		return userExport(ctx, g, rest)
	case "user erase":
		return userErase(ctx, g, rest)
	case "device-routes get":
		return deviceRoutesGet(ctx, g, rest)
	case "device-routes set":
		return deviceRoutesSet(ctx, g, rest)
	case "edge add":
		return edgeAdd(ctx, g, rest)
	case "edge list":
		return edgeList(ctx, g)
	case "edge revoke":
		return edgeRevoke(ctx, g, rest)
	case "connector add":
		return connectorAdd(ctx, g, rest)
	case "connector list":
		return connectorList(ctx, g, rest)
	case "connector revoke":
		return connectorRevoke(ctx, g, rest)
	case "app set":
		return appSet(ctx, g, rest)
	case "app list":
		return appList(ctx, g, rest)
	case "admin-token add":
		return adminTokenAdd(ctx, g, rest)
	case "admin-token list":
		return adminTokenList(ctx, g, rest)
	case "admin-token revoke":
		return adminTokenRevoke(ctx, g, rest)
	case "whoami":
		return whoami(ctx, g)
	case "audit":
		if len(rest) > 0 && rest[0] == "verify" {
			return auditVerify(ctx, g, rest[1:])
		}
		return audit(ctx, g, rest)
	case "categories":
		return listCategories(ctx, g, rest)
	case "dlp-dataset":
		return dlpDataset(ctx, g, rest)
	case "oidc":
		return oidcCmd(ctx, g, rest)
	case "signals":
		return signalsCmd(ctx, g, rest)
	case "saml":
		return samlCmd(ctx, g, rest)
	case "local-user":
		return localUserCmd(ctx, g, rest)
	case "retention":
		return retentionCmd(ctx, g, rest)
	case "client-updates":
		return clientUpdatesCmd(ctx, g, rest)
	case "export":
		return exportCmd(ctx, g, rest)
	case "egress":
		return egressCmd(ctx, g, rest)
	case "site":
		return siteCmd(ctx, g, rest)
	case "isolation-nodes":
		return isolationNodesCmd(ctx, g, rest)
	case "info":
		var info api.AdminInfo
		if err := g.do(ctx, http.MethodGet, "/v1/admin/info", nil, &info); err != nil {
			return err
		}
		fmt.Printf("control URL  %s\nroot sha256  %s\nversion      %s\nfeatures     %s\n", info.ControlURL, info.RootSHA256, info.Version, strings.Join(info.Features, ", "))
		return nil
	case "inspection-ca":
		return inspectionCA(ctx, g, rest)
	case "pq-check":
		return pqCheck(ctx, g, rest)
	case "store migrate":
		return storeMigrate(ctx, rest)
	case "store backup":
		return storeBackup(ctx, rest)
	case "store rotate-kek":
		return storeRotateKEK(ctx, rest)
	case "store restore":
		return storeRestore(ctx, rest)
	}
	return fmt.Errorf("unknown command %q (run without arguments for help)", cmd)
}

// --- HTTP client ---

type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.status, e.msg) }

func (g *globals) tlsConfig() (*tls.Config, error) {
	pem, err := os.ReadFile(g.ca)
	if err != nil {
		return nil, fmt.Errorf("read CA %s: %w", g.ca, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificate in %s", g.ca)
	}
	cfg := pqsession.Harden(&tls.Config{RootCAs: pool})
	// The server must prove the Control Plane identity (SPIFFE URI), not just a host name.
	cfg.VerifyConnection = pki.ExpectServer(pki.ServerControlPlane, "")
	if g.expectEdge != "" {
		cfg.VerifyConnection = pki.ExpectServer(pki.ServerEdge, g.expectEdge)
	}
	return cfg, nil
}

// readSecretFile reads a secret from a file that must not be readable by group or others.
func readSecretFile(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s must not be accessible by group or others (chmod 600)", path)
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: secret file path is an operator-supplied flag
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func (g *globals) do(ctx context.Context, method, path string, in, out any) error {
	_, err := g.doIfMatch(ctx, method, path, "", in, out)
	return err
}

// doIfMatch is do with an If-Match header (when match is not empty). It returns the ETag of
// the answer.
func (g *globals) doIfMatch(ctx context.Context, method, path, match string, in, out any) (string, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return "", err
		}
		body = bytes.NewReader(b)
	}
	resp, err := g.send(ctx, method, path, match, body)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return "", err
	}
	tag := resp.Header.Get("ETag")
	if b, ok := out.(*[]byte); ok { // non-JSON body (PEM download)
		*b = raw
		return tag, nil
	}
	if out != nil && len(raw) > 0 {
		return tag, json.Unmarshal(raw, out)
	}
	return tag, nil
}

// download copies the response body to w, whatever its size.
func (g *globals) download(ctx context.Context, method, path string, w io.Writer) error {
	resp, err := g.send(ctx, method, path, "", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(w, resp.Body); err != nil {
		return fmt.Errorf("incomplete download: %w", err)
	}
	return nil
}

// send makes a request, with the admin token on admin routes. A status other than 2xx is
// returned as an *apiError. body is JSON, or nil; match is the If-Match header, or empty.
func (g *globals) send(ctx context.Context, method, path, match string, body io.Reader) (*http.Response, error) {
	cfg, err := g.tlsConfig()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(g.url, "/")+path, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if match != "" {
		req.Header.Set("If-Match", match)
	}
	if strings.HasPrefix(path, "/v1/admin/") {
		if g.token == "" {
			return nil, errors.New("admin token required (-token or $OPENSASE_ADMIN_TOKEN)")
		}
		req.Header.Set("Authorization", "Bearer "+g.token)
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 == 2 {
		return resp, nil
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var e struct {
		Error string `json:"error"`
	}
	msg := strings.TrimSpace(string(raw))
	if json.Unmarshal(raw, &e) == nil && e.Error != "" {
		msg = e.Error
	}
	return nil, &apiError{resp.StatusCode, msg}
}

// rootPin returns the hex SHA-256 of the first certificate (the provider root) in the CA file.
func (g *globals) rootPin() (string, error) {
	b, err := os.ReadFile(g.ca)
	if err != nil {
		return "", fmt.Errorf("read CA %s: %w", g.ca, err)
	}
	certs, err := pki.ParseCertsPEM(b)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(sum[:]), nil
}

func isStatus(err error, code int) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.status == code
}

// --- commands ---

func pkiInit(args []string) error {
	fs := flag.NewFlagSet("pki init", flag.ExitOnError)
	dir := fs.String("dir", "deploy/dev/pki", "PKI directory (Edge material goes to DIR/edge)")
	edgeID := fs.String("edge-id", "edge-1", "edge ID")
	sessionURL := fs.String("session-url", "https://edge:8443", "edge session URL given to devices")
	wgEndpoint := fs.String("wg-endpoint", "edge:51820", "edge WireGuard endpoint given to devices")
	brokerAddr := fs.String("broker-addr", "edge:8444", "edge broker address Connectors dial (empty: none)")
	backboneEndpoint := fs.String("backbone-endpoint", "", "edge backbone host:port reached by other Edges (empty: none)")
	region := fs.String("region", "dev", "edge region")
	cpSAN := fs.String("cp-san", sanList(pki.KindControlPlane), "comma-separated DNS names / IPs of the Control Plane certificate")
	edgeSAN := fs.String("edge-san", sanList(pki.KindEdge), "comma-separated DNS names / IPs of the Edge certificate")
	_ = fs.Parse(args)

	cpDNS, cpIPs := pki.ParseSANs(*cpSAN)
	edDNS, edIPs := pki.ParseSANs(*edgeSAN)
	if err := pki.InitDir(*dir, pki.InitOptions{
		EdgeID:   *edgeID,
		CPSANs:   pki.ServerCertOptions{DNSNames: cpDNS, IPs: cpIPs},
		EdgeSANs: pki.ServerCertOptions{DNSNames: edDNS, IPs: edIPs},
	}); err != nil {
		return err
	}
	_, pub, err := pki.LoadWireGuardKey(filepath.Join(*dir, pki.EdgeDir, pki.EdgeWGKeyFile))
	if err != nil {
		return err
	}
	edges := []api.EdgeInfo{{ID: *edgeID, Region: *region, SessionURL: *sessionURL, WGEndpoint: *wgEndpoint, WGPublicKey: encodeB64(pub), BrokerAddr: *brokerAddr, BackboneEndpoint: *backboneEndpoint}}
	b, _ := json.MarshalIndent(edges, "", "  ")
	if err := os.WriteFile(filepath.Join(*dir, "edges.json"), append(b, '\n'), 0o644); err != nil { //nolint:gosec // G306: edges.json holds only public edge metadata (IDs, URLs, public keys)
		return err
	}
	fmt.Fprintf(os.Stderr, "PKI ready in %s (edge %s at %s)\n", *dir, *edgeID, *sessionURL)
	return nil
}

// sanList returns the dev default SANs of a server kind as a flag default.
func sanList(k pki.ServerKind) string {
	dns, ips := pki.DevServerSANs(k)
	out := append([]string(nil), dns...)
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return strings.Join(out, ",")
}

func exportCA(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("pki export-ca", flag.ExitOnError)
	out := fs.String("o", "", "write to file instead of stdout")
	_ = fs.Parse(args)
	var b api.PKIBundle
	if err := g.do(ctx, http.MethodGet, "/v1/pki/ca", nil, &b); err != nil {
		return err
	}
	if *out != "" {
		return os.WriteFile(*out, []byte(b.CAPEM), 0o644) //nolint:gosec // G306: CA certificate is public
	}
	_, err := io.WriteString(os.Stdout, b.CAPEM)
	return err
}

func bootstrap(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("bootstrap", flag.ExitOnError)
	tenant := fs.String("tenant", "acme", "tenant ID")
	tenantName := fs.String("tenant-name", "", "tenant name (default: the ID)")
	userID := fs.String("user-id", "user-1", "user ID")
	email := fs.String("email", "user@example.com", "user email")
	name := fs.String("name", "Dev User", "user name")
	maxUses := fs.Int("max-uses", 5, "provisioning key uses")
	validFor := fs.Duration("valid-for", 24*time.Hour, "provisioning key validity")
	public := fs.String("control-url", "", "Control Plane URL as devices reach it (default: -url)")
	edgeID := fs.String("edge-id", "edge-1", "edge ID to register (empty: none)")
	_ = fs.Parse(args)
	if *public == "" {
		*public = g.url
	}
	pin, err := g.rootPin()
	if err != nil {
		return err
	}
	if *tenantName == "" {
		*tenantName = *tenant
	}
	err = g.do(ctx, http.MethodPost, "/v1/admin/tenants", api.AdminTenant{ID: *tenant, Name: *tenantName}, nil)
	switch {
	case err == nil:
		fmt.Fprintf(os.Stderr, "tenant %s created\n", *tenant)
	case isStatus(err, http.StatusConflict):
		fmt.Fprintf(os.Stderr, "tenant %s exists\n", *tenant)
	default:
		return fmt.Errorf("create tenant: %w", err)
	}
	err = g.do(ctx, http.MethodPost, "/v1/admin/tenants/"+url.PathEscape(*tenant)+"/users", api.AdminUser{ID: *userID, Email: *email, Name: *name}, nil)
	switch {
	case err == nil:
		fmt.Fprintf(os.Stderr, "user %s created\n", *userID)
	case isStatus(err, http.StatusConflict):
		fmt.Fprintf(os.Stderr, "user %s exists\n", *userID)
	default:
		return fmt.Errorf("create user: %w", err)
	}
	if *edgeID != "" {
		if err := registerEdge(ctx, g, *edgeID, ""); err != nil {
			return err
		}
	}
	var k api.ProvisioningKey
	if err := g.do(ctx, http.MethodPost, "/v1/admin/tenants/"+url.PathEscape(*tenant)+"/provisioning-keys",
		api.ProvisioningKeyRequest{UserID: *userID, MaxUses: *maxUses, ValidFor: int(validFor.Seconds())}, &k); err != nil {
		return fmt.Errorf("create provisioning key: %w", err)
	}
	pinned := strings.TrimRight(strings.SplitN(*public, "#", 2)[0], "/") + "#sha256=" + pin
	// PROPOSAL (QR payload, not yet in pkg/api): opensase://enroll?control=<pinned URL>&key=<key>
	enrollURI := "opensase://enroll?" + url.Values{"control": {pinned}, "key": {k.Key}}.Encode()
	fmt.Fprintf(os.Stderr, "provisioning key for %s (max %d uses, expires %s)\n", *userID, *maxUses, k.ExpiresAt.Format(time.RFC3339))
	// stdout is KEY=VALUE lines so scripts can parse them.
	fmt.Printf("CONTROL_URL=%s\nPROVISIONING_KEY=%s\nENROLL_URI=%s\n", pinned, k.Key, enrollURI)
	return nil
}

func tenantFlag(fs *flag.FlagSet) *string {
	return fs.String("tenant", envOr("OPENSASE_TENANT", "acme"), "tenant ID ($OPENSASE_TENANT)")
}

func policySet(ctx context.Context, g *globals, args []string) error {
	return runPolicySet(ctx, g, args, os.Stderr)
}

func runPolicySet(ctx context.Context, g policyDoer, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("policy set", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := tenantFlag(fs)
	file := fs.String("f", "", "policy JSON file (api.TenantPolicy)")
	note := fs.String("note", "", "short note kept in the policy history")
	confirmWithin := fs.Duration("confirm-within", 0, "undo the change unless confirmed within this time (0 = off, 1m to 1h)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("-f is required")
	}
	confirmSec, err := confirmWithinSeconds(*confirmWithin)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*file) //nolint:gosec // G304: policy file path is an operator-supplied flag
	if err != nil {
		return err
	}
	var tp api.TenantPolicy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&tp); err != nil {
		return fmt.Errorf("parse %s: %w", *file, err)
	}
	q := url.Values{}
	if *note != "" {
		q.Set("note", *note)
	}
	if confirmSec > 0 {
		q.Set("confirmWithin", strconv.Itoa(confirmSec))
	}
	path := policyPath(*tenant)
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	if err := g.do(ctx, http.MethodPut, path, tp, nil); err != nil {
		return err
	}
	if confirmSec == 0 {
		fmt.Fprintf(stderr, "policy applied to tenant %s (%d rules); device snapshots recompiled\n", *tenant, len(tp.Rules))
		return nil
	}
	var p api.PolicyPending
	if err := g.do(ctx, http.MethodGet, policyPath(*tenant)+"/pending", nil, &p); err != nil {
		return fmt.Errorf("policy saved, but reading pending state failed: %w", err)
	}
	if p.Version == 0 {
		fmt.Fprintln(stderr, "policy did not change; nothing waits for confirmation")
		return nil
	}
	fmt.Fprintf(stderr, "policy applied to tenant %s (%d rules); device snapshots recompiled\n", *tenant, len(tp.Rules))
	writePendingNotice(stderr, *tenant, p)
	return nil
}

func policyGet(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("policy get", flag.ExitOnError)
	tenant := tenantFlag(fs)
	_ = fs.Parse(args)
	var tp api.TenantPolicy
	if err := g.do(ctx, http.MethodGet, "/v1/admin/tenants/"+url.PathEscape(*tenant)+"/policy", nil, &tp); err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(tp)
}

func flows(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("flows", flag.ExitOnError)
	tenant := tenantFlag(fs)
	limit := fs.Int("limit", 50, "number of records")
	asJSON := fs.Bool("json", false, "print JSON")
	_ = fs.Parse(args)
	var b api.FlowBatch
	if err := g.do(ctx, http.MethodGet, fmt.Sprintf("/v1/admin/tenants/%s/flows?limit=%d", url.PathEscape(*tenant), *limit), nil, &b); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(b)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "START\tWHERE\tDEVICE\tPROTO\tDESTINATION\tDOMAIN\tACTION\tLAYER\tRULE\tOUT\tIN")
	for _, r := range b.Records {
		dev := r.DeviceID
		if len(dev) > 8 {
			dev = dev[:8]
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\n",
			r.Start.Local().Format("15:04:05"), r.Where, dev, r.Flow.Protocol,
			net.JoinHostPort(r.Flow.DstIP, fmt.Sprint(r.Flow.DstPort)), dash(r.Flow.Domain),
			r.Decision.Action, r.Decision.Layer, dash(r.Decision.RuleID), r.BytesOut, r.BytesIn)
	}
	return tw.Flush()
}

func devices(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("devices", flag.ExitOnError)
	tenant := tenantFlag(fs)
	_ = fs.Parse(args)
	var ds []struct {
		ID, UserID, Name, Platform string
		Revoked                    bool
		CreatedAt                  time.Time
	}
	if err := g.do(ctx, http.MethodGet, "/v1/admin/tenants/"+url.PathEscape(*tenant)+"/devices", nil, &ds); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tUSER\tNAME\tPLATFORM\tREVOKED\tCREATED")
	for _, d := range ds {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\t%s\n", d.ID, d.UserID, d.Name, d.Platform, d.Revoked, d.CreatedAt.Local().Format(time.DateTime))
	}
	return tw.Flush()
}

func revoke(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	tenant := tenantFlag(fs)
	dev := fs.String("device", "", "device ID")
	_ = fs.Parse(args)
	if *dev == "" {
		return errors.New("-device is required")
	}
	return g.do(ctx, http.MethodPost, "/v1/admin/tenants/"+url.PathEscape(*tenant)+"/devices/"+url.PathEscape(*dev)+"/revoke", nil, nil)
}

func userExport(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("user export", flag.ExitOnError)
	tenant := tenantFlag(fs)
	user := fs.String("user", "", "user ID")
	out := fs.String("out", "", "write JSON to this file (mode 0600) instead of stdout")
	_ = fs.Parse(args)
	if *user == "" {
		return errors.New("-user is required")
	}
	// A long history takes longer than a normal request.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), max(g.timeout, exportTimeout))
	defer cancel()
	get := func(w io.Writer) error {
		return g.download(ctx, http.MethodPost, "/v1/admin/tenants/"+url.PathEscape(*tenant)+"/users/"+url.PathEscape(*user)+"/export", w)
	}
	if *out == "" {
		return get(os.Stdout)
	}
	if err := writeFileAtomic(*out, get); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "exported user %s to %s\n", *user, *out)
	return nil
}

const exportTimeout = 30 * time.Minute

// writeFileAtomic creates path (mode 0600) with what write produces. If write fails, path is
// left as it was: a partial file must not pass for a complete one.
func writeFileAtomic(path string, write func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*") // mode 0600
	if err != nil {
		return err
	}
	err = write(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

func userErase(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("user erase", flag.ExitOnError)
	tenant := tenantFlag(fs)
	user := fs.String("user", "", "user ID")
	yes := fs.Bool("yes", false, "confirm permanent erasure of the user and all their data")
	_ = fs.Parse(args)
	if *user == "" {
		return errors.New("-user is required")
	}
	if !*yes {
		return errors.New("erasure cannot be undone; pass -yes")
	}
	var res api.UserErased
	if err := g.do(ctx, http.MethodDelete, "/v1/admin/tenants/"+url.PathEscape(*tenant)+"/users/"+url.PathEscape(*user), nil, &res); err != nil {
		return err
	}
	fmt.Printf("user %s erased: %d devices, %d flow records, %d experience samples\n", *user, len(res.Devices), res.Flows, res.Experience)
	return nil
}

type cidrList []string

func (c *cidrList) String() string     { return strings.Join(*c, ",") }
func (c *cidrList) Set(v string) error { *c = append(*c, v); return nil }

func deviceRoutesGet(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("device-routes get", flag.ExitOnError)
	tenant := tenantFlag(fs)
	dev := fs.String("device", "", "device ID")
	asJSON := fs.Bool("json", false, "print JSON")
	_ = fs.Parse(args)
	if *dev == "" {
		return errors.New("-device is required")
	}
	var dr api.DeviceRoutes
	if err := g.do(ctx, http.MethodGet, "/v1/admin/tenants/"+url.PathEscape(*tenant)+"/devices/"+url.PathEscape(*dev)+"/routes", nil, &dr); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(dr)
	}
	for _, c := range dr.CIDRs {
		fmt.Println(c)
	}
	return nil
}

func deviceRoutesSet(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("device-routes set", flag.ExitOnError)
	tenant := tenantFlag(fs)
	dev := fs.String("device", "", "device ID")
	var cidrs cidrList
	fs.Var(&cidrs, "cidr", "authorized CIDR prefix (repeatable; empty set clears)")
	_ = fs.Parse(args)
	if *dev == "" {
		return errors.New("-device is required")
	}
	payload := api.DeviceRoutes{CIDRs: []string(cidrs)}
	if payload.CIDRs == nil {
		payload.CIDRs = []string{}
	}
	if err := g.do(ctx, http.MethodPut, "/v1/admin/tenants/"+url.PathEscape(*tenant)+"/devices/"+url.PathEscape(*dev)+"/routes", payload, nil); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "updated routes for device %s (%d CIDRs)\n", *dev, len(payload.CIDRs))
	return nil
}

// pqCheck performs a handshake with the hardened config and reports the key exchange.
// Servers that require a client certificate (the Edge) still report the curve, because
// in TLS 1.3 the client finishes its handshake before the server checks the certificate.
func pqCheck(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("pq-check", flag.ExitOnError)
	fs.StringVar(&g.expectEdge, "edge-id", "", "expect the Edge with this ID instead of the Control Plane")
	_ = fs.Parse(args)
	cfg, err := g.tlsConfig()
	if err != nil {
		return err
	}
	u, err := url.Parse(g.url)
	if err != nil || u.Host == "" {
		return fmt.Errorf("bad URL %q", g.url)
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	cfg.ServerName = u.Hostname()
	d := &tls.Dialer{Config: cfg}
	c, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return fmt.Errorf("handshake with %s: %w", host, err)
	}
	defer c.Close()
	cs := c.(*tls.Conn).ConnectionState()
	if err := pqsession.CheckPostQuantum(cs); err != nil {
		return err
	}
	fmt.Printf("%s: TLS 1.3, key exchange %s, cipher %s, server %s\n", host, cs.CurveID, tls.CipherSuiteName(cs.CipherSuite), cs.PeerCertificates[0].Subject.CommonName)
	return nil
}

type adminEdge = api.AdminEdge

// registerEdge registers an edge; tenantID != "" makes it a Private Edge of that tenant (ADR-0014).
func registerEdge(ctx context.Context, g *globals, id, tenantID string) error {
	err := g.do(ctx, http.MethodPost, "/v1/admin/edges", adminEdge{ID: id, TenantID: tenantID}, nil)
	switch {
	case err == nil:
		fmt.Fprintf(os.Stderr, "edge %s registered\n", id)
	case isStatus(err, http.StatusConflict):
		fmt.Fprintf(os.Stderr, "edge %s already registered\n", id)
	default:
		return fmt.Errorf("register edge: %w", err)
	}
	return nil
}

func edgeAdd(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("edge add", flag.ExitOnError)
	id := fs.String("id", "", "edge ID (as in its certificate, spiffe://opensase/edge/<id>)")
	tenant := fs.String("tenant", "", "bind the edge to this tenant: a Private Edge (ADR-0014); empty = public multi-tenant edge")
	_ = fs.Parse(args)
	if *id == "" {
		return errors.New("-id is required")
	}
	return registerEdge(ctx, g, *id, *tenant)
}

func edgeList(ctx context.Context, g *globals) error {
	var es []adminEdge
	if err := g.do(ctx, http.MethodGet, "/v1/admin/edges", nil, &es); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTENANT\tREVOKED\tCREATED")
	for _, e := range es {
		tenant := e.TenantID
		if tenant == "" {
			tenant = "(public)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%v\t%s\n", e.ID, tenant, e.Revoked, e.CreatedAt.Local().Format(time.DateTime))
	}
	return tw.Flush()
}

func edgeRevoke(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("edge revoke", flag.ExitOnError)
	id := fs.String("id", "", "edge ID")
	_ = fs.Parse(args)
	if *id == "" {
		return errors.New("-id is required")
	}
	return g.do(ctx, http.MethodPost, "/v1/admin/edges/"+url.PathEscape(*id)+"/revoke", nil, nil)
}

// --- Tenant admin tokens (ST-03) ---

func adminTokensPath(tenant string) string {
	return "/v1/admin/tenants/" + url.PathEscape(tenant) + "/admin-tokens"
}

func adminTokenAdd(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("admin-token add", flag.ExitOnError)
	tenant := tenantFlag(fs)
	name := fs.String("name", "", "token name (who or what uses it)")
	validFor := fs.Duration("valid-for", 0, "validity (default 90 days, at most 365)")
	role := fs.String("role", "admin", "admin | policy-editor | viewer (ADR-0027)")
	out := fs.String("token-out", "", "write the token to this file (mode 0600, must not exist) instead of stdout")
	_ = fs.Parse(args)
	if *name == "" {
		return errors.New("-name is required")
	}
	var c api.AdminTokenCreated
	if err := g.do(ctx, http.MethodPost, adminTokensPath(*tenant), api.AdminTokenRequest{Name: *name, ValidFor: int(validFor.Seconds()), Role: *role}, &c); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "admin token %s (%s) for tenant %s, valid until %s; it is shown only once\n",
		c.ID, c.Name, c.TenantID, c.ExpiresAt.Local().Format(time.DateTime))
	if *out != "" {
		if err := writeNewSecret(*out, c.Token); err != nil {
			return fmt.Errorf("admin token %s created, but writing it failed (revoke it and retry): %w", c.ID, err)
		}
		fmt.Fprintf(os.Stderr, "token written to %s\n", *out)
		fmt.Printf("ADMIN_TOKEN_ID=%s\n", c.ID)
		return nil
	}
	fmt.Printf("ADMIN_TOKEN_ID=%s\nADMIN_TOKEN=%s\n", c.ID, c.Token)
	return nil
}

func adminTokenList(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("admin-token list", flag.ExitOnError)
	tenant := tenantFlag(fs)
	_ = fs.Parse(args)
	var ts []api.AdminToken
	if err := g.do(ctx, http.MethodGet, adminTokensPath(*tenant), nil, &ts); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tROLE\tREVOKED\tCREATED\tEXPIRES\tLAST USED")
	for _, t := range ts {
		used := "-"
		if !t.LastUsed.IsZero() {
			used = t.LastUsed.Local().Format(time.DateTime)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%s\t%s\t%s\n", t.ID, t.Name, t.Role, t.Revoked, t.CreatedAt.Local().Format(time.DateTime), t.ExpiresAt.Local().Format(time.DateTime), used)
	}
	return tw.Flush()
}

func adminTokenRevoke(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("admin-token revoke", flag.ExitOnError)
	tenant := tenantFlag(fs)
	id := fs.String("id", "", "admin token ID")
	_ = fs.Parse(args)
	if *id == "" {
		return errors.New("-id is required")
	}
	if err := g.do(ctx, http.MethodPost, adminTokensPath(*tenant)+"/"+url.PathEscape(*id)+"/revoke", nil, nil); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "admin token %s revoked\n", *id)
	return nil
}

func whoami(ctx context.Context, g *globals) error {
	var id api.AdminIdentity
	if err := g.do(ctx, http.MethodGet, "/v1/admin/whoami", nil, &id); err != nil {
		return err
	}
	if id.Role == "super" {
		fmt.Println("super-admin (all tenants, Edge registry)")
		return nil
	}
	fmt.Printf("tenant %s of %s (token %s)\n", id.TenantRole, id.TenantID, id.TokenID)
	return nil
}

func audit(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	tenant := fs.String("tenant", "", "tenant ID (default: every tenant, super-admin only)")
	limit := fs.Int("limit", 100, "maximum entries (at most 1000)")
	asJSON := fs.Bool("json", false, "print JSON")
	_ = fs.Parse(args)
	path := "/v1/admin/audit"
	if *tenant != "" {
		path = "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/audit"
	}
	var es []api.AuditEntry
	if err := g.do(ctx, http.MethodGet, path+"?limit="+strconv.Itoa(*limit), nil, &es); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(es)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tACTOR\tTENANT\tMETHOD\tPATH\tSTATUS")
	for _, e := range es {
		tn := e.TenantID
		if tn == "" {
			tn = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\n", e.At.Local().Format(time.DateTime), e.Actor, tn, e.Method, e.Path, e.Status)
	}
	return tw.Flush()
}

// writeNewSecret writes v to a new file with mode 0600; it refuses to overwrite.
func writeNewSecret(path, v string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: operator-chosen output path, created exclusively
	if err != nil {
		return err
	}
	_, werr := fmt.Fprintln(f, v)
	return errors.Join(werr, f.Close())
}

// --- Connectors and private apps (ADR-0013) ---

func connectorsPath(tenant string) string {
	return "/v1/admin/tenants/" + url.PathEscape(tenant) + "/connectors"
}

func connectorAdd(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("connector add", flag.ExitOnError)
	tenant := tenantFlag(fs)
	name := fs.String("name", "", "connector name")
	group := fs.String("group", "", "connector group (default \"default\")")
	keyOut := fs.String("key-out", "", "also write the provisioning key to this file (mode 0600, must not exist)")
	_ = fs.Parse(args)
	if *name == "" {
		return errors.New("-name is required")
	}
	var c api.AdminConnectorCreated
	if err := g.do(ctx, http.MethodPost, connectorsPath(*tenant), api.AdminConnectorRequest{Name: *name, Group: *group}, &c); err != nil {
		return err
	}
	if *keyOut != "" {
		f, err := os.OpenFile(*keyOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("connector %s created, but writing the key failed (revoke it and retry): %w", c.Connector.ID, err)
		}
		_, werr := fmt.Fprintln(f, c.ProvisioningKey)
		if err := errors.Join(werr, f.Close()); err != nil {
			return fmt.Errorf("connector %s created, but writing the key failed (revoke it and retry): %w", c.Connector.ID, err)
		}
		fmt.Fprintf(os.Stderr, "provisioning key written to %s\n", *keyOut)
	}
	fmt.Fprintf(os.Stderr, "connector %s (%s) created in group %s; the provisioning key is single use, valid 24h, and shown only once\n",
		c.Connector.ID, c.Connector.Name, c.Connector.Group)
	// stdout is KEY=VALUE lines so scripts can parse them.
	fmt.Printf("CONNECTOR_ID=%s\nPROVISIONING_KEY=%s\n", c.Connector.ID, c.ProvisioningKey)
	return nil
}

func connectorList(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("connector list", flag.ExitOnError)
	tenant := tenantFlag(fs)
	_ = fs.Parse(args)
	var cs []api.AdminConnector
	if err := g.do(ctx, http.MethodGet, connectorsPath(*tenant), nil, &cs); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tGROUP\tREVOKED\tCREATED\tLAST SEEN")
	for _, c := range cs {
		seen := "-"
		if !c.LastSeen.IsZero() {
			seen = c.LastSeen.Local().Format(time.DateTime)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%s\t%s\n", c.ID, c.Name, c.Group, c.Revoked, c.CreatedAt.Local().Format(time.DateTime), seen)
	}
	return tw.Flush()
}

func connectorRevoke(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("connector revoke", flag.ExitOnError)
	tenant := tenantFlag(fs)
	id := fs.String("id", "", "connector ID")
	_ = fs.Parse(args)
	if *id == "" {
		return errors.New("-id is required")
	}
	if err := g.do(ctx, http.MethodPost, connectorsPath(*tenant)+"/"+url.PathEscape(*id)+"/revoke", nil, nil); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "connector %s revoked\n", *id)
	return nil
}

func policyPath(tenant string) string {
	return "/v1/admin/tenants/" + url.PathEscape(tenant) + "/policy"
}

// appSet replaces TenantPolicy.PrivateApps (read-modify-write of the tenant policy).
func appSet(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("app set", flag.ExitOnError)
	tenant := tenantFlag(fs)
	file := fs.String("file", "", "JSON file with []api.TenantPrivateApp")
	_ = fs.Parse(args)
	if *file == "" {
		return errors.New("-file is required")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	var apps []api.TenantPrivateApp
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&apps); err != nil {
		return fmt.Errorf("parse %s: %w", *file, err)
	}
	var tp api.TenantPolicy
	tag, err := g.doIfMatch(ctx, http.MethodGet, policyPath(*tenant), "", nil, &tp)
	if err != nil {
		return err
	}
	tp.PrivateApps = apps
	// Only on top of the policy just read: another admin may be saving at the same time.
	_, err = g.doIfMatch(ctx, http.MethodPut, policyPath(*tenant), tag, tp, nil)
	var ae *apiError
	if errors.As(err, &ae) && ae.status == http.StatusPreconditionFailed {
		return errors.New("the policy changed in the meantime: run the command again")
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%d private apps set for tenant %s; device snapshots and connector configs updated\n", len(apps), *tenant)
	return nil
}

func appList(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("app list", flag.ExitOnError)
	tenant := tenantFlag(fs)
	asJSON := fs.Bool("json", false, "print JSON ([]api.TenantPrivateApp, accepted by app set)")
	_ = fs.Parse(args)
	var tp api.TenantPolicy
	if err := g.do(ctx, http.MethodGet, policyPath(*tenant), nil, &tp); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if tp.PrivateApps == nil {
			tp.PrivateApps = []api.TenantPrivateApp{}
		}
		return enc.Encode(tp.PrivateApps)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tGROUP\tDOMAINS\tPORTS\tUSERS")
	for _, a := range tp.PrivateApps {
		ports := make([]string, 0, len(a.Ports))
		for _, p := range a.Ports {
			if p.To != 0 && p.To != p.From {
				ports = append(ports, fmt.Sprintf("%d-%d", p.From, p.To))
			} else {
				ports = append(ports, fmt.Sprint(p.From))
			}
		}
		users := "all"
		if len(a.Users) > 0 {
			users = strings.Join(a.Users, ",")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", a.ID, dash(a.Name), a.ConnectorGroup, strings.Join(a.Domains, ","), strings.Join(ports, ","), users)
	}
	return tw.Flush()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func encodeB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// inspectionCA downloads the tenant's web inspection root (ADR-0018), the certificate the
// tenant's devices must trust for TLS inspection.
func inspectionCA(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("inspection-ca", flag.ExitOnError)
	tenant := tenantFlag(fs)
	out := fs.String("o", "", "write the PEM to FILE (default stdout)")
	_ = fs.Parse(args)
	var pemBytes []byte
	if err := g.do(ctx, http.MethodGet, "/v1/admin/tenants/"+url.PathEscape(*tenant)+"/inspection-ca", nil, &pemBytes); err != nil {
		return err
	}
	if _, err := pki.ParseCertsPEM(pemBytes); err != nil {
		return fmt.Errorf("inspection root: %w", err)
	}
	if *out == "" {
		_, err := os.Stdout.Write(pemBytes)
		return err
	}
	return os.WriteFile(*out, pemBytes, 0o644) //nolint:gosec // G306: a public CA certificate
}

// listCategories prints the web category list the Control Plane loaded (ADR-0022).
func listCategories(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("categories", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	_ = fs.Parse(args)
	var cat api.CategoryCatalog
	if err := g.do(ctx, http.MethodGet, "/v1/admin/categories", nil, &cat); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(cat)
	}
	if cat.Version == "" {
		fmt.Println("no category list loaded (controlplane -categories-file / -categories-url)")
		return nil
	}
	fmt.Printf("%s (%s), version %s, loaded %s\n", cat.Source, cat.Licence, cat.Version, cat.LoadedAt.Local().Format(time.DateTime))
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tTYPE\tDOMAINS\tTITLE")
	for _, c := range cat.Categories {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n", c.Name, c.Type, c.Domains, c.Title)
	}
	return tw.Flush()
}

// auditVerify checks the admin audit hash chain (ADR-0028). It exits non-zero when the chain
// is broken or a pinned head does not match.
func auditVerify(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("audit verify", flag.ExitOnError)
	id := fs.Int64("id", 0, "entry ID of a head hash published earlier")
	hash := fs.String("hash", "", "the hash published for -id")
	_ = fs.Parse(args)
	path := "/v1/admin/audit/verify"
	if *id > 0 && *hash != "" {
		path += fmt.Sprintf("?id=%d&hash=%s", *id, url.QueryEscape(*hash))
	}
	var v api.AuditVerification
	if err := g.do(ctx, http.MethodGet, path, nil, &v); err != nil {
		return err
	}
	fmt.Printf("entries %d, head entry %d, head %s\n", v.Entries, v.HeadID, v.Head)
	if v.AnchorID > 0 {
		fmt.Printf("entries up to %d removed by retention (anchored)\n", v.AnchorID)
	}
	if v.Pinned != "" {
		fmt.Printf("published head of entry %d: %s\n", *id, v.Pinned)
	}
	if v.BadID != 0 {
		return fmt.Errorf("audit chain broken at entry %d: %s", v.BadID, v.Reason)
	}
	if !v.OK {
		return errors.New("audit history does not match the published head")
	}
	fmt.Println("audit chain OK")
	return nil
}

type fileList []string

func (f *fileList) String() string     { return strings.Join(*f, ",") }
func (f *fileList) Set(v string) error { *f = append(*f, v); return nil }

// dlpDataset manages DLP datasets (ADR-0029). Values and documents are read locally and sent
// once; the Control Plane keeps only keyed hashes.
func dlpDataset(ctx context.Context, g *globals, args []string) error {
	if len(args) == 0 {
		return errors.New("dlp-dataset put|list|delete")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("dlp-dataset "+sub, flag.ExitOnError)
	tenant := tenantFlag(fs)
	name := fs.String("name", "", "dataset name")
	kind := fs.String("kind", "values", "values | document | records (CSV rows)")
	var files fileList
	fs.Var(&files, "file", "values file (one per line) or document (repeatable)")
	_ = fs.Parse(args)
	base := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/dlp-datasets"
	switch sub {
	case "list":
		var ds []api.DLPDataset
		if err := g.do(ctx, http.MethodGet, base, nil, &ds); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tKIND\tENTRIES\tUPDATED")
		for _, d := range ds {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n", d.Name, d.Kind, d.Entries, d.UpdatedAt.Local().Format(time.DateTime))
		}
		return tw.Flush()
	case "delete":
		return g.do(ctx, http.MethodDelete, base+"/"+url.PathEscape(*name), nil, nil)
	case "put":
		if *name == "" || len(files) == 0 {
			return errors.New("-name and at least one -file are required")
		}
		req := api.DLPDatasetRequest{Kind: *kind}
		for _, f := range files {
			b, err := os.ReadFile(f) //nolint:gosec // G304: files named by the operator
			if err != nil {
				return err
			}
			switch *kind {
			case "values":
				for _, line := range strings.Split(string(b), "\n") {
					if line = strings.TrimSpace(line); line != "" {
						req.Values = append(req.Values, line)
					}
				}
			case "records":
				cr := csv.NewReader(bytes.NewReader(b))
				cr.FieldsPerRecord = -1
				rows, err := cr.ReadAll()
				if err != nil {
					return fmt.Errorf("%s: %w", f, err)
				}
				req.Records = append(req.Records, rows...)
			default:
				req.Documents = append(req.Documents, b)
			}
		}
		var d api.DLPDataset
		if err := g.do(ctx, http.MethodPut, base+"/"+url.PathEscape(*name), req, &d); err != nil {
			return err
		}
		fmt.Printf("dataset %s (%s): %d entries\n", d.Name, d.Kind, d.Entries)
		return nil
	}
	return fmt.Errorf("unknown dlp-dataset command %q", sub)
}

// oidcCmd manages tenant OpenID Connect configuration (issue #17, slice B, ADR-0031).
func oidcCmd(ctx context.Context, g *globals, args []string) error {
	if len(args) == 0 {
		return errors.New("oidc get|set|delete")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("oidc "+sub, flag.ExitOnError)
	tenant := tenantFlag(fs)
	switch sub {
	case "get":
		asJSON := fs.Bool("json", false, "print JSON")
		_ = fs.Parse(args)
		var o api.TenantOIDC
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/oidc"
		if err := g.do(ctx, http.MethodGet, path, nil, &o); err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(o) //nolint:gosec // G117: the server never returns the secret (HasSecret only), so the field is empty
		}
		fmt.Printf("issuer       %s\n", o.Issuer)
		fmt.Printf("client ID    %s\n", o.ClientID)
		fmt.Printf("has secret   %t\n", o.HasSecret)
		fmt.Println("group roles:")
		grps := make([]string, 0, len(o.GroupRoles))
		for grp := range o.GroupRoles {
			grps = append(grps, grp)
		}
		sort.Strings(grps)
		for _, grp := range grps {
			fmt.Printf("  %s -> %s\n", grp, o.GroupRoles[grp])
		}
		fmt.Printf("redirect URL %s\n", o.RedirectURL)
		return nil

	case "set":
		issuer := fs.String("issuer", "", "identity provider issuer URL (https)")
		clientID := fs.String("client-id", "", "client ID")
		clientSecretFile := fs.String("client-secret-file", "", "file containing client secret (mode 0600)")
		var groups fileList
		fs.Var(&groups, "group", "group to role mapping in GROUP=ROLE format (repeatable)")
		_ = fs.Parse(args)

		if *issuer == "" || *clientID == "" {
			return errors.New("-issuer, -client-id, and at least one -group G=ROLE are required")
		}

		groupRoles, err := parseGroupRoles(groups)
		if err != nil {
			return err
		}

		var secret string
		if *clientSecretFile != "" {
			s, err := readSecretFile(*clientSecretFile)
			if err != nil {
				return err
			}
			secret = s
		}

		req := api.TenantOIDC{
			Issuer:       *issuer,
			ClientID:     *clientID,
			ClientSecret: secret,
			GroupRoles:   groupRoles,
		}
		var out api.TenantOIDC
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/oidc"
		if err := g.do(ctx, http.MethodPut, path, req, &out); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "OIDC configured for tenant %s\n", *tenant)
		fmt.Printf("redirect URL: %s\n", out.RedirectURL)
		return nil

	case "delete":
		_ = fs.Parse(args)
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/oidc"
		if err := g.do(ctx, http.MethodDelete, path, nil, nil); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "OIDC removed for tenant %s\n", *tenant)
		return nil
	}
	return fmt.Errorf("unknown oidc command %q", sub)
}

func parseGroupRoles(groups []string) (map[string]string, error) {
	if len(groups) == 0 {
		return nil, errors.New("at least one -group G=ROLE is required")
	}
	groupRoles := make(map[string]string, len(groups))
	for _, item := range groups {
		idx := strings.LastIndex(item, "=")
		if idx <= 0 || idx == len(item)-1 {
			return nil, fmt.Errorf("invalid -group format %q: expected GROUP=ROLE", item)
		}
		role := item[idx+1:]
		if role != api.TenantRoleAdmin && role != api.TenantRolePolicyEditor && role != api.TenantRoleViewer {
			return nil, fmt.Errorf("invalid role %q: must be admin, policy-editor, or viewer", role)
		}
		groupRoles[item[:idx]] = role
	}
	return groupRoles, nil
}

// samlCmd manages per-tenant SAML 2.0 identity provider configuration (ADR-0047).
func samlCmd(ctx context.Context, g *globals, args []string) error {
	if len(args) == 0 {
		return errors.New("saml get|set|delete")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("saml "+sub, flag.ExitOnError)
	tenant := tenantFlag(fs)
	switch sub {
	case "get":
		asJSON := fs.Bool("json", false, "print JSON")
		_ = fs.Parse(args)
		var out api.TenantSAML
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/saml"
		if err := g.do(ctx, http.MethodGet, path, nil, &out); err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(out)
		}
		printTenantSAML(out)
		return nil

	case "set":
		metadataFile := fs.String("metadata-file", "", "file containing IdP metadata XML")
		metadataURL := fs.String("metadata-url", "", "IdP metadata URL (https)")
		groupAttr := fs.String("group-attribute", "", "SAML attribute name carrying group memberships")
		var groupRoleFlags fileList
		fs.Var(&groupRoleFlags, "group-role", "group to role mapping in GROUP=ROLE format (repeatable)")
		_ = fs.Parse(args)

		hasFile := strings.TrimSpace(*metadataFile) != ""
		hasURL := strings.TrimSpace(*metadataURL) != ""
		if hasFile == hasURL {
			return errors.New("exactly one of -metadata-file or -metadata-url is required")
		}
		if strings.TrimSpace(*groupAttr) == "" {
			return errors.New("-group-attribute is required")
		}
		if len(groupRoleFlags) == 0 {
			return errors.New("at least one -group-role GROUP=ROLE is required")
		}
		groupRoles, err := parseGroupRoles(groupRoleFlags)
		if err != nil {
			return err
		}

		req := api.TenantSAML{
			IDPMetadataURL: strings.TrimSpace(*metadataURL),
			GroupAttribute: strings.TrimSpace(*groupAttr),
			GroupRoles:     groupRoles,
		}
		if hasFile {
			raw, err := os.ReadFile(*metadataFile)
			if err != nil {
				return err
			}
			req.IDPMetadataXML = string(raw)
		}
		var out api.TenantSAML
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/saml"
		if err := g.do(ctx, http.MethodPut, path, req, &out); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "SAML configured for tenant %s\n", *tenant)
		fmt.Printf("entity ID    %s\n", out.EntityID)
		fmt.Printf("ACS URL      %s\n", out.ACSURL)
		fmt.Printf("metadata URL %s\n", out.MetadataURL)
		return nil

	case "delete":
		_ = fs.Parse(args)
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/saml"
		if err := g.do(ctx, http.MethodDelete, path, nil, nil); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "SAML removed for tenant %s\n", *tenant)
		return nil
	}
	return fmt.Errorf("unknown saml command %q", sub)
}

func printTenantSAML(s api.TenantSAML) {
	if s.IDPEntityID != "" {
		fmt.Printf("IdP entity ID    %s\n", s.IDPEntityID)
	}
	if s.IDPMetadataURL != "" {
		fmt.Printf("IdP metadata URL %s\n", s.IDPMetadataURL)
	}
	fmt.Printf("group attribute  %s\n", s.GroupAttribute)
	fmt.Println("group roles:")
	grps := make([]string, 0, len(s.GroupRoles))
	for grp := range s.GroupRoles {
		grps = append(grps, grp)
	}
	sort.Strings(grps)
	for _, grp := range grps {
		fmt.Printf("  %s -> %s\n", grp, s.GroupRoles[grp])
	}
	fmt.Printf("entity ID        %s\n", s.EntityID)
	fmt.Printf("ACS URL          %s\n", s.ACSURL)
	fmt.Printf("metadata URL     %s\n", s.MetadataURL)
}

// retentionCmd manages per-tenant data retention (ADR-0039).
func retentionCmd(ctx context.Context, g *globals, args []string) error {
	if len(args) == 0 {
		return errors.New("retention get|set")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("retention "+sub, flag.ExitOnError)
	tenant := tenantFlag(fs)
	switch sub {
	case "get":
		asJSON := fs.Bool("json", false, "print JSON")
		_ = fs.Parse(args)
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/retention"
		var r api.TenantRetention
		if err := g.do(ctx, http.MethodGet, path, nil, &r); err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(r)
		}
		printRetention(r)
		return nil

	case "set":
		flows := fs.Int("flows", 0, "flow record retention in days (0 = Control Plane default, 1-365)")
		experience := fs.Int("experience", 0, "experience sample retention in days (0 = Control Plane default, 1-365)")
		_ = fs.Parse(args)

		var setFlows, setExperience bool
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "flows":
				setFlows = true
			case "experience":
				setExperience = true
			}
		})
		if !setFlows && !setExperience {
			return errors.New("at least one of -flows or -experience is required")
		}
		if setFlows && (*flows < 0 || *flows > api.MaxRetentionDays) {
			return fmt.Errorf("-flows must be between 0 and %d", api.MaxRetentionDays)
		}
		if setExperience && (*experience < 0 || *experience > api.MaxRetentionDays) {
			return fmt.Errorf("-experience must be between 0 and %d", api.MaxRetentionDays)
		}

		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/retention"
		var cur api.TenantRetention
		if err := g.do(ctx, http.MethodGet, path, nil, &cur); err != nil {
			return err
		}
		req := api.TenantRetention{
			FlowDays:       cur.FlowDays,
			ExperienceDays: cur.ExperienceDays,
		}
		if setFlows {
			req.FlowDays = *flows
		}
		if setExperience {
			req.ExperienceDays = *experience
		}
		var out api.TenantRetention
		if err := g.do(ctx, http.MethodPut, path, req, &out); err != nil {
			return err
		}
		printRetention(out)
		return nil
	}
	return fmt.Errorf("unknown retention command %q", sub)
}

func formatRetentionDays(days, def int) string {
	if days == 0 {
		return fmt.Sprintf("0 days (default: %d days)", def)
	}
	return fmt.Sprintf("%d days", days)
}

func printRetention(r api.TenantRetention) {
	fmt.Printf("Flow records: %s\n", formatRetentionDays(r.FlowDays, r.DefaultFlowDays))
	fmt.Printf("Experience samples: %s\n", formatRetentionDays(r.ExperienceDays, r.DefaultFlowDays))
	fmt.Printf("Admin audit: %d days (global)\n", r.AuditDays)
}

// clientUpdatesCmd manages per-tenant client update settings and update requests (ADR-0043, ADR-0065).
func clientUpdatesCmd(ctx context.Context, g *globals, args []string) error {
	return runClientUpdatesCmd(ctx, g, args, os.Stdout, os.Stderr)
}

func runClientUpdatesCmd(ctx context.Context, g apiDoer, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("client-updates get|set|devices|request|cancel")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("client-updates "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := tenantFlag(fs)
	switch sub {
	case "get":
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(args); err != nil {
			return err
		}
		var u api.TenantClientUpdates
		if err := g.do(ctx, http.MethodGet, clientUpdatesPath(*tenant), nil, &u); err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(u)
		}
		printClientUpdates(stdout, u)
		return nil

	case "set":
		ver := fs.String("version", "", `recommended client version (semver, or "" for the Control Plane version)`)
		autoUpdate := fs.String("auto-update", "", "Windows auto-update window: off or HH:MM-HH:MM (device local time)")
		if err := fs.Parse(args); err != nil {
			return err
		}

		var setVersion, setAutoUpdate bool
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "version":
				setVersion = true
			case "auto-update":
				setAutoUpdate = true
			}
		})
		if !setVersion && !setAutoUpdate {
			return errors.New("at least one of -version or -auto-update is required")
		}

		path := clientUpdatesPath(*tenant)
		var cur api.TenantClientUpdates
		if err := g.do(ctx, http.MethodGet, path, nil, &cur); err != nil {
			return err
		}
		req := api.TenantClientUpdates{
			RecommendedVersion: cur.RecommendedVersion,
			AutoUpdate:         cur.AutoUpdate,
		}
		if setVersion {
			req.RecommendedVersion = *ver
		}
		if setAutoUpdate {
			req.AutoUpdate = *autoUpdate
		}
		var out api.TenantClientUpdates
		if err := g.do(ctx, http.MethodPut, path, req, &out); err != nil {
			return err
		}
		printClientUpdates(stdout, out)
		return nil

	case "devices":
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(args); err != nil {
			return err
		}
		var ds []api.ClientUpdateDevice
		if err := g.do(ctx, http.MethodGet, clientUpdatesPath(*tenant)+"/devices", nil, &ds); err != nil {
			return err
		}
		if *asJSON {
			if ds == nil {
				ds = []api.ClientUpdateDevice{}
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(ds)
		}
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "DEVICE\tVERSION\tUPDATE")
		for _, d := range ds {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", d.DeviceID, dash(printable(d.ClientVersion)), clientUpdateText(d))
		}
		return tw.Flush()

	case "request":
		rawDevices := fs.String("device", "", "comma-separated device IDs")
		ver := fs.String("version", "", "target client version (default: tenant effective version)")
		if err := fs.Parse(args); err != nil {
			return err
		}
		deviceIDs := parseCSV(*rawDevices)
		if len(deviceIDs) == 0 {
			return errors.New("-device is required")
		}
		req := api.ClientUpdateRequestCreate{
			DeviceIDs: deviceIDs,
			Version:   *ver,
		}
		var res api.ClientUpdateRequestResult
		if err := g.do(ctx, http.MethodPost, clientUpdatesPath(*tenant)+"/requests", req, &res); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Version:    %s\n", res.Version)
		fmt.Fprintf(stdout, "Requested:  %s\n", dash(strings.Join(res.Requested, ", ")))
		fmt.Fprintf(stdout, "Up to date: %s\n", dash(strings.Join(res.UpToDate, ", ")))
		return nil

	case "cancel":
		id := fs.String("id", "", "update request ID")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if *id == "" {
			return errors.New("-id is required")
		}
		path := clientUpdatesPath(*tenant) + "/requests/" + url.PathEscape(*id)
		if err := g.do(ctx, http.MethodDelete, path, nil, nil); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "update request %s cancelled\n", *id)
		return nil
	}
	return fmt.Errorf("unknown client-updates command %q", sub)
}

func clientUpdatesPath(tenant string) string {
	return "/v1/admin/tenants/" + url.PathEscape(tenant) + "/client-updates"
}

// printable quotes text a device reported when it could change the terminal or the table.
func printable(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !strconv.IsPrint(r) }) {
		return strconv.Quote(s)
	}
	return s
}

func clientUpdateText(d api.ClientUpdateDevice) string {
	if d.UpToDate {
		return "up to date"
	}
	if d.Status == nil || !d.Status.CanInstall {
		if d.Request != nil {
			return fmt.Sprintf("by hand (requested %s)", d.Request.Version)
		}
		return "by hand"
	}
	switch d.Status.Phase {
	case api.UpdatePhaseFailed:
		if d.Status.Error == "" {
			return "failed"
		}
		return fmt.Sprintf("failed: %q", d.Status.Error)
	case api.UpdatePhaseWaiting:
		if !d.Status.InstallBy.IsZero() {
			return "installs by " + d.Status.InstallBy.Format(time.RFC3339)
		}
	case api.UpdatePhaseDownloading, api.UpdatePhaseVerifying, api.UpdatePhaseInstalling:
		return d.Status.Phase
	}
	if d.Request != nil {
		return "requested " + d.Request.Version
	}
	return "-"
}

func printClientUpdates(w io.Writer, u api.TenantClientUpdates) {
	rec := u.RecommendedVersion
	if rec == "" {
		if u.EffectiveVersion != "" {
			rec = fmt.Sprintf("(default: %s)", u.EffectiveVersion)
		} else {
			rec = "(default: none)"
		}
	}
	eff := u.EffectiveVersion
	if eff == "" {
		eff = "(none)"
	}
	releaseURL := u.ReleaseURL
	if releaseURL == "" {
		releaseURL = "(none)"
	}
	fmt.Fprintf(w, "Recommended version: %s\n", rec)
	fmt.Fprintf(w, "Effective version:   %s\n", eff)
	fmt.Fprintf(w, "Release URL:         %s\n", releaseURL)
	fmt.Fprintf(w, "Auto-update:         %s\n", u.AutoUpdate)
}

// exportCmd manages per-tenant log export destinations (ADR-0042).
func exportCmd(ctx context.Context, g *globals, args []string) error {
	if len(args) == 0 {
		return errors.New("export list|add|rm|test")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("export "+sub, flag.ExitOnError)
	tenant := tenantFlag(fs)
	switch sub {
	case "list":
		asJSON := fs.Bool("json", false, "print JSON")
		_ = fs.Parse(args)
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/exports"
		var ds []api.ExportDestination
		if err := g.do(ctx, http.MethodGet, path, nil, &ds); err != nil {
			return err
		}
		if *asJSON {
			if ds == nil {
				ds = []api.ExportDestination{}
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(ds) //nolint:gosec // G117: responses never include secrets (HasAuthorization/HasSigningSecret only)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tKIND\tSTREAMS\tENABLED\tLAST SUCCESS\tLAST ERROR\tLAG")
		for _, d := range ds {
			lastSuccess := "-"
			lastErr := "-"
			var lag int64
			if d.Status != nil {
				if !d.Status.LastSuccess.IsZero() {
					lastSuccess = d.Status.LastSuccess.Local().Format(time.DateTime)
				}
				if d.Status.LastError != "" {
					lastErr = d.Status.LastError
				}
				lag = d.Status.Lag
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%t\t%s\t%s\t%d\n",
				d.ID, d.Name, d.Kind, strings.Join(d.Streams, ","), d.Enabled, lastSuccess, lastErr, lag)
		}
		return tw.Flush()

	case "add":
		name := fs.String("name", "", "destination name (1-64 characters)")
		kind := fs.String("kind", "", "syslog | webhook")
		streams := fs.String("streams", "flows,audit", "comma-separated streams: flows, audit")
		address := fs.String("address", "", "syslog host:port (kind=syslog)")
		caFile := fs.String("ca-file", "", "optional CA PEM file (kind=syslog)")
		targetURL := fs.String("url", "", "webhook https:// URL (kind=webhook)")
		authFile := fs.String("authorization-file", "", "file holding the Authorization header value (mode 0600, kind=webhook)")
		secretFile := fs.String("signing-secret-file", "", "file holding the HMAC signing secret (mode 0600, kind=webhook)")
		disabled := fs.Bool("disabled", false, "create the destination disabled")
		_ = fs.Parse(args)
		if *name == "" || *kind == "" {
			return errors.New("-name and -kind (syslog|webhook) are required")
		}
		var streamList []string
		for _, s := range strings.Split(*streams, ",") {
			if s = strings.TrimSpace(s); s != "" {
				streamList = append(streamList, s)
			}
		}
		if len(streamList) == 0 {
			return errors.New("-streams must list at least one stream (flows, audit)")
		}
		var caPEM string
		if *caFile != "" {
			b, err := os.ReadFile(*caFile) //nolint:gosec // G304: operator-supplied CA file path
			if err != nil {
				return err
			}
			caPEM = string(b)
		}
		var authHeader string
		if *authFile != "" {
			v, err := readSecretFile(*authFile)
			if err != nil {
				return err
			}
			authHeader = v
		}
		var signingSecret string
		if *secretFile != "" {
			v, err := readSecretFile(*secretFile)
			if err != nil {
				return err
			}
			signingSecret = v
		}
		req := api.ExportDestination{
			Name:          *name,
			Kind:          *kind,
			Streams:       streamList,
			Enabled:       !*disabled,
			Address:       *address,
			CAPEM:         caPEM,
			URL:           *targetURL,
			Authorization: authHeader,
			SigningSecret: signingSecret,
		}
		var created api.ExportDestination
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/exports"
		if err := g.do(ctx, http.MethodPost, path, req, &created); err != nil {
			return err
		}
		fmt.Printf("export destination %s (%s, %s) created\n", created.ID, created.Name, created.Kind)
		return nil

	case "rm":
		id := fs.String("id", "", "export destination ID")
		_ = fs.Parse(args)
		if *id == "" {
			return errors.New("-id is required")
		}
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/exports/" + url.PathEscape(*id)
		if err := g.do(ctx, http.MethodDelete, path, nil, nil); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "export destination %s removed\n", *id)
		return nil

	case "test":
		id := fs.String("id", "", "export destination ID")
		_ = fs.Parse(args)
		if *id == "" {
			return errors.New("-id is required")
		}
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/exports/" + url.PathEscape(*id) + "/test"
		var res api.ExportTestResult
		if err := g.do(ctx, http.MethodPost, path, nil, &res); err != nil {
			return err
		}
		if !res.OK {
			return fmt.Errorf("test failed: %s", res.Error)
		}
		fmt.Printf("export destination %s: OK\n", *id)
		return nil
	}
	return fmt.Errorf("unknown export command %q", sub)
}

// storeMigrate copies a SQLite Control Plane database into an empty PostgreSQL database
// (ADR-0033). It works on the database files directly, not through the API: stop the
// Control Plane first.
func storeMigrate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("store migrate", flag.ExitOnError)
	from := fs.String("from", "", "SQLite database of the stopped Control Plane")
	to := fs.String("to", os.Getenv("OPENSASE_DB"), "PostgreSQL URL (default $OPENSASE_DB)")
	_ = fs.Parse(args)
	if *from == "" || !store.IsPostgres(*to) {
		return errors.New("store migrate needs -from FILE.db and a postgres:// URL in -to or $OPENSASE_DB")
	}
	if _, err := os.Stat(*from); err != nil {
		return err
	}
	src, err := store.Open(ctx, *from)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	dst, err := store.Open(ctx, *to)
	if err != nil {
		return err
	}
	defer func() { _ = dst.Close() }()
	counts, err := src.CopyTo(ctx, dst)
	if err != nil {
		return err
	}
	for _, c := range counts {
		fmt.Printf("%-28s %d\n", c.Table, c.Rows)
	}
	fmt.Println("copied; row counts and the audit chain verified. Start the Control Plane with -db set to the PostgreSQL URL.")
	return nil
}

// storeBackup writes a consistent copy of a SQLite database (issue #67).
func storeBackup(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("store backup", flag.ExitOnError)
	db := fs.String("db", "", "SQLite database of the Control Plane")
	out := fs.String("o", "", "backup file to create")
	_ = fs.Parse(args)
	if *db == "" || *out == "" {
		return errors.New("store backup needs -db and -o")
	}
	if _, err := os.Stat(*db); err != nil {
		return err
	}
	st, err := store.Open(ctx, *db)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	if err := st.Backup(ctx, *out); err != nil {
		return err
	}
	fmt.Println("backup written to", *out, "(also back up the PKI directory)")
	return nil
}

// storeRotateKEK re-seals every stored secret with a new installation key (ADR-0062).
func storeRotateKEK(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("store rotate-kek", flag.ExitOnError)
	db := fs.String("db", "", "SQLite database path or postgres:// URL of the stopped Control Plane")
	kekPath := fs.String("kek", "", "current 32-byte key encryption key file")
	newKEKPath := fs.String("new-kek", "", "new 32-byte key encryption key file (created with mode 0600 if missing)")
	_ = fs.Parse(args)
	if *db == "" || *kekPath == "" || *newKEKPath == "" {
		return errors.New("store rotate-kek needs -db, -kek and -new-kek")
	}
	if !store.IsPostgres(*db) {
		if _, err := os.Stat(*db); err != nil {
			return err
		}
	}
	oldKey, err := os.ReadFile(*kekPath) //nolint:gosec // G304: operator-supplied key path
	if err != nil {
		return err
	}
	defer clear(oldKey)
	if len(oldKey) != 32 {
		return fmt.Errorf("%s: key encryption key must be 32 bytes, got %d", filepath.Base(*kekPath), len(oldKey))
	}
	newKey, err := pki.LoadOrCreateKEK(*newKEKPath)
	if err != nil {
		return err
	}
	defer clear(newKey)
	if bytes.Equal(oldKey, newKey) {
		return errors.New("the new key is the same as the current key")
	}
	st, err := store.Open(ctx, *db)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	from, err := pki.NewKeySealer(oldKey)
	if err != nil {
		return err
	}
	to, err := pki.NewKeySealer(newKey)
	if err != nil {
		return err
	}
	n, err := st.RekeySecrets(ctx, from, to, func(tenantID, kind string, sealed []byte) ([]byte, error) {
		return pki.RekeyCAKey(oldKey, newKey, tenantID, kind, sealed)
	})
	if err != nil {
		return err
	}
	fmt.Printf("re-sealed %d values. Now replace ca-kek.key with %s on every Control Plane replica, then start them. Keep the old key only with backups taken before now.\n", n, *newKEKPath)
	return nil
}

// storeRestore checks a backup and restores it (issue #67).
func storeRestore(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("store restore", flag.ExitOnError)
	from := fs.String("from", "", "backup file")
	to := fs.String("to", "", "database path to create (move the old one aside first)")
	_ = fs.Parse(args)
	if *from == "" || *to == "" {
		return errors.New("store restore needs -from and -to")
	}
	if err := store.Restore(ctx, *from, *to); err != nil {
		return err
	}
	fmt.Println("restored to", *to, "; the audit chain verifies. Restore the PKI directory from the same backup, then start the Control Plane.")
	return nil
}

// egressCmd manages dedicated egress addresses per tenant per Edge (ADR-0045).
func egressCmd(ctx context.Context, g *globals, args []string) error {
	if len(args) == 0 {
		return errors.New("egress get|set|rm|tenant")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("egress "+sub, flag.ExitOnError)
	switch sub {
	case "get":
		edgeID := fs.String("edge", "", "edge ID")
		asJSON := fs.Bool("json", false, "print JSON")
		_ = fs.Parse(args)
		if *edgeID == "" {
			return errors.New("-edge is required")
		}
		var out api.EdgeEgress
		if err := g.do(ctx, http.MethodGet, "/v1/admin/edges/"+url.PathEscape(*edgeID)+"/egress", nil, &out); err != nil {
			return err
		}
		if *asJSON {
			if out.Assignments == nil {
				out.Assignments = []api.EgressAssignment{}
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(out)
		}
		return printEdgeEgress(out)

	case "set":
		edgeID := fs.String("edge", "", "edge ID")
		tenant := fs.String("tenant", "", "tenant ID")
		rawAddrs := fs.String("addresses", "", "comma-separated IPv4 and/or IPv6 egress addresses")
		_ = fs.Parse(args)
		if *edgeID == "" {
			return errors.New("-edge is required")
		}
		if *tenant == "" {
			return errors.New("-tenant is required")
		}
		var addrs []string
		for _, part := range strings.Split(*rawAddrs, ",") {
			if s := strings.TrimSpace(part); s != "" {
				addrs = append(addrs, s)
			}
		}
		if len(addrs) == 0 {
			return errors.New("-addresses is required")
		}
		path := "/v1/admin/edges/" + url.PathEscape(*edgeID) + "/egress"
		var cur api.EdgeEgress
		if err := g.do(ctx, http.MethodGet, path, nil, &cur); err != nil {
			return err
		}
		next := make([]api.EgressAssignment, 0, len(cur.Assignments)+1)
		replaced := false
		for _, a := range cur.Assignments {
			if a.TenantID == *tenant {
				next = append(next, api.EgressAssignment{TenantID: *tenant, Addresses: addrs})
				replaced = true
			} else {
				next = append(next, a)
			}
		}
		if !replaced {
			next = append(next, api.EgressAssignment{TenantID: *tenant, Addresses: addrs})
		}
		var out api.EdgeEgress
		if err := g.do(ctx, http.MethodPut, path, api.EdgeEgress{Assignments: next}, &out); err != nil {
			return err
		}
		return printEdgeEgress(out)

	case "rm":
		edgeID := fs.String("edge", "", "edge ID")
		tenant := fs.String("tenant", "", "tenant ID")
		_ = fs.Parse(args)
		if *edgeID == "" {
			return errors.New("-edge is required")
		}
		if *tenant == "" {
			return errors.New("-tenant is required")
		}
		path := "/v1/admin/edges/" + url.PathEscape(*edgeID) + "/egress"
		var cur api.EdgeEgress
		if err := g.do(ctx, http.MethodGet, path, nil, &cur); err != nil {
			return err
		}
		next := make([]api.EgressAssignment, 0, len(cur.Assignments))
		for _, a := range cur.Assignments {
			if a.TenantID != *tenant {
				next = append(next, a)
			}
		}
		if err := g.do(ctx, http.MethodPut, path, api.EdgeEgress{Assignments: next}, nil); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "egress assignment removed for tenant %s on edge %s\n", *tenant, *edgeID)
		return nil

	case "tenant":
		tenant := tenantFlag(fs)
		asJSON := fs.Bool("json", false, "print JSON")
		_ = fs.Parse(args)
		var out api.TenantEgress
		if err := g.do(ctx, http.MethodGet, "/v1/admin/tenants/"+url.PathEscape(*tenant)+"/egress", nil, &out); err != nil {
			return err
		}
		if *asJSON {
			if out.Edges == nil {
				out.Edges = []api.TenantEdgeEgress{}
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(out)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "EDGE\tREGION\tADDRESSES")
		for _, e := range out.Edges {
			region := e.Region
			if region == "" {
				region = "-"
			}
			addrs := "(shared)"
			if len(e.Addresses) > 0 {
				addrs = strings.Join(e.Addresses, ", ")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\n", e.EdgeID, region, addrs)
		}
		return tw.Flush()
	}
	return fmt.Errorf("unknown egress command %q", sub)
}

func printEdgeEgress(e api.EdgeEgress) error {
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "TENANT\tADDRESSES")
	for _, a := range e.Assignments {
		fmt.Fprintf(tw, "%s\t%s\n", a.TenantID, strings.Join(a.Addresses, ", "))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(e.Missing) > 0 {
		fmt.Printf("\nMissing on host: %s\n", strings.Join(e.Missing, ", "))
	}
	return nil
}
