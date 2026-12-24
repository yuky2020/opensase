package edge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/categories"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Remote browser isolation on the Edge (ADR-0059): an isolated host never reaches the device.
// A top-level navigation gets the viewer page with a signed single-use ticket; every other
// request gets 403 and no byte of the real site.

const (
	ticketTTL = 60 * time.Second
	// isolatePrefix is the reserved path prefix the viewer uses on the isolated host's origin.
	isolatePrefix          = "/.opensase/isolate/"
	ruleIsolateUninspected = "isolate:uninspected"  // isolated host the Edge cannot inspect
	ruleIsolateNoCapacity  = "isolate:no-capacity"  // no isolation node had a free slot
	ruleIsolateDeviceLimit = "isolate:device-limit" // the device holds its most sessions (T31)
	viewerCSP              = "default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; media-src 'self' blob:"
	viewerClearSiteData    = `"cache", "cookies", "storage", "executionContexts"`
	maxTicketLen           = 4096
	maxUsedTickets         = 1 << 16
)

//go:embed isolate/viewer/index.html isolate/viewer/viewer.js isolate/viewer/viewer.css
var viewerFS embed.FS

var viewerPage = template.Must(template.ParseFS(viewerFS, "isolate/viewer/index.html"))

// ticketClaims is what a viewer ticket carries. URL is the page the user navigated to; it is
// never logged (its query string may hold personal data).
type ticketClaims struct {
	DeviceID string    `json:"d"`
	Tenant   string    `json:"t"`
	URL      string    `json:"u"`
	Rule     string    `json:"r"`
	Exp      time.Time `json:"e"`
	Nonce    [16]byte  `json:"n"`
}

// ticketSigner issues and redeems viewer tickets with an Ed25519 key that lives only in this
// Edge's memory: a restart invalidates outstanding tickets, which only costs a page reload.
type ticketSigner struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey

	mu   sync.Mutex
	used map[[16]byte]time.Time // nonce -> expiry
}

func newTicketSigner() (*ticketSigner, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &ticketSigner{priv: priv, pub: pub, used: map[[16]byte]time.Time{}}, nil
}

// issue signs t, filling a random nonce. The token is base64url(json) "." base64url(sig).
func (s *ticketSigner) issue(t ticketClaims) (string, error) {
	if t.Exp.IsZero() {
		return "", errors.New("ticket: no expiry")
	}
	if _, err := rand.Read(t.Nonce[:]); err != nil {
		return "", err
	}
	b, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(s.priv, b)
	return base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

var errTicket = errors.New("ticket invalid, expired or already used")

// redeem verifies tok for deviceID at now and consumes it.
func (s *ticketSigner) redeem(tok, deviceID string, now time.Time) (ticketClaims, error) {
	var t ticketClaims
	if len(tok) > maxTicketLen {
		return t, errTicket
	}
	p, sg, ok := strings.Cut(tok, ".")
	if !ok {
		return t, errTicket
	}
	b, err1 := base64.RawURLEncoding.DecodeString(p)
	sig, err2 := base64.RawURLEncoding.DecodeString(sg)
	if err1 != nil || err2 != nil || !ed25519.Verify(s.pub, b, sig) {
		return t, errTicket
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return ticketClaims{}, errTicket
	}
	if now.After(t.Exp) || t.DeviceID == "" || t.DeviceID != deviceID {
		return ticketClaims{}, errTicket
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	if _, seen := s.used[t.Nonce]; seen || len(s.used) >= maxUsedTickets {
		return ticketClaims{}, errTicket
	}
	s.used[t.Nonce] = t.Exp
	return t, nil
}

// prune forgets nonces whose tickets have expired: they can no longer be redeemed anyway.
func (s *ticketSigner) prune(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
}

func (s *ticketSigner) pruneLocked(now time.Time) {
	for n, exp := range s.used {
		if now.After(exp) {
			delete(s.used, n)
		}
	}
}

func (s *ticketSigner) usedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.used)
}

// isNavigation reports whether r is a top-level page load: GET, no upgrade, and either the
// Fetch Metadata of a document navigation or, from a client that sends none, an Accept
// header asking for HTML. Frames, sub-resources and scripted requests are not navigations.
func isNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet || r.Header.Get("Upgrade") != "" {
		return false
	}
	mode, dest := r.Header.Get("Sec-Fetch-Mode"), r.Header.Get("Sec-Fetch-Dest")
	if mode != "" || dest != "" {
		return (mode == "" || mode == "navigate") && dest == "document"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// inspectedHost reports whether name has an outcome that needs inspection (ADR-0057,
// ADR-0059) and the rule that gives it: a readonly or isolate URL rule for the host
// ("readonly:url:<id>", "isolate:url:<id>"), else, unless a URL rule for the whole host
// decides first, an isolate category ("isolate:cat:<c>") before a read-only one. Blocked
// categories are decided before this, on DNS and on the flow. DNS AllowDomains do not exempt
// a host (they lift blocks, not these outcomes).
func (e *Edge) inspectedHost(c *policy.Compiled, name string) (policy.Action, string, bool) {
	if name == "" {
		return "", "", false
	}
	if act, id, ok := c.InspectedRule(name); ok {
		return act, string(act) + ":url:" + id, true
	}
	if _, _, ok := c.HostRule(name); ok {
		return "", "", false
	}
	if rule, ok := e.categoryOutcome(c, name, c.IsolateCategories(), "isolate"); ok {
		return policy.ActionIsolate, rule, true
	}
	if rule, ok := e.categoryOutcome(c, name, c.ReadOnlyCategories(), "readonly"); ok {
		return policy.ActionReadOnly, rule, true
	}
	return "", "", false
}

// categoryOutcome reports the first of the categories want that name is in, as
// "<prefix>:cat:<category>".
func (e *Edge) categoryOutcome(c *policy.Compiled, name string, want []string, prefix string) (string, bool) {
	if name == "" || len(want) == 0 {
		return "", false
	}
	cs := e.cats.Load()
	if cs == nil {
		return "", false
	}
	// unknown keeps its exemptions: DNS allow domains (where the Control Plane puts its own,
	// the Edge and the identity provider hosts) and the tenant's names.
	if slices.Contains(want, categories.UnknownName) && (c.DNSAllows(name) || tenantName(c, nil, name)) {
		want = slices.DeleteFunc(slices.Clone(want), func(n string) bool { return n == categories.UnknownName })
	}
	if cat, ok := cs.db.Lookup(name, want); ok {
		return prefix + ":cat:" + cat, true
	}
	return "", false
}

// uninspected is the decision for a flow to a host with outcome act that the Edge will not
// inspect: a block, or with failOpenUninspected a logged allow (block false).
func uninspected(c *policy.Compiled, act policy.Action) (policy.Decision, bool) {
	rule := ruleReadOnlyUninspected
	if act == policy.ActionIsolate {
		rule = ruleIsolateUninspected
	}
	d := policy.Decision{Action: policy.ActionBlock, RuleID: rule, Layer: LayerWeb, Log: true}
	if c.FailOpenUninspected() {
		d.Action = policy.ActionAllow
		return d, false
	}
	return d, true
}

// isolate returns the isolate rule for a request that the URL rules decided with act and
// rule: an isolate rule; no rule: the host's isolate category; "" otherwise.
func (w *webFlow) isolate(act policy.Action, rule string) string {
	switch {
	case act == policy.ActionIsolate:
		return "isolate:url:" + rule
	case rule != "":
		return ""
	}
	r, _ := w.e.categoryOutcome(w.c, w.host, w.c.IsolateCategories(), "isolate")
	return r
}

// serveIsolated answers every request to an isolated host. Nothing is forwarded upstream.
func (w *webFlow) serveIsolated(rw http.ResponseWriter, r *http.Request, rule string) {
	if strings.HasPrefix(r.URL.Path, isolatePrefix) {
		w.serveIsolateAsset(rw, r)
		return
	}
	if !isNavigation(r) || w.e.tickets == nil {
		rw.Header().Set("Cache-Control", "no-store")
		rw.WriteHeader(http.StatusForbidden)
		return
	}
	scheme := "https"
	if w.scheme == "http" {
		scheme = "http"
	}
	tok, err := w.e.tickets.issue(ticketClaims{
		DeviceID: w.d.id, Tenant: w.tenant, URL: scheme + "://" + w.host + r.URL.RequestURI(), Rule: rule,
		Exp: time.Now().Add(ticketTTL),
	})
	if err != nil {
		w.e.log.Warn("isolation ticket", "err", err)
		rw.WriteHeader(http.StatusInternalServerError)
		return
	}
	var page bytes.Buffer
	if err := viewerPage.Execute(&page, struct{ Host, Ticket string }{w.host, tok}); err != nil {
		rw.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.record(policy.ActionIsolate, rule)
	h := rw.Header()
	setViewerHeaders(h)
	h.Set("Clear-Site-Data", viewerClearSiteData)
	h.Set("Content-Type", "text/html; charset=utf-8")
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write(page.Bytes())
}

// setViewerHeaders sets the headers shared by the viewer page and its assets.
func setViewerHeaders(h http.Header) {
	h.Set("Content-Security-Policy", viewerCSP)
	h.Set("Cache-Control", "no-store")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Del("Set-Cookie")
}

// serveIsolateAsset serves the viewer's script and style sheet; any other reserved path is
// 404. Assets never carry Clear-Site-Data: it would reload the viewer.
func (w *webFlow) serveIsolateAsset(rw http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		switch strings.TrimPrefix(r.URL.Path, isolatePrefix) {
		case "session":
			w.serveIsolateSession(rw, r)
			return
		case "end":
			w.serveIsolateEnd(rw, r)
			return
		case "files", "files/copy", "files/dismiss", "files/take":
			w.serveIsolateFiles(rw, r, strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, isolatePrefix+"files"), "/"))
			return
		}
	}
	var file, ctype string
	switch strings.TrimPrefix(r.URL.Path, isolatePrefix) {
	case "viewer.js":
		file, ctype = "isolate/viewer/viewer.js", "text/javascript; charset=utf-8"
	case "viewer.css":
		file, ctype = "isolate/viewer/viewer.css", "text/css; charset=utf-8"
	}
	if file == "" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		rw.Header().Set("Cache-Control", "no-store")
		rw.WriteHeader(http.StatusNotFound)
		return
	}
	b, err := viewerFS.ReadFile(file)
	if err != nil {
		rw.WriteHeader(http.StatusInternalServerError)
		return
	}
	setViewerHeaders(rw.Header())
	rw.Header().Set("Content-Type", ctype)
	rw.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = rw.Write(b)
	}
}

// Viewer session limits.
const (
	maxViewerBody          = 64 << 10
	minViewerW, maxViewerW = 320, 3840
	minViewerH, maxViewerH = 240, 2160
)

// mediaAddr is the address that the device sends its session media from. The relay has an IPv4
// address only, so that is the IPv4 tunnel address, also for a page opened over IPv6.
func (w *webFlow) mediaAddr() netip.Addr {
	if src := w.src.Addr().Unmap(); src != w.d.ip6 {
		return src
	}
	return w.d.ip4
}

// serveIsolateSession redeems the viewer's ticket and starts a remote browser session:
// {ticket, offer, width, height} -> {session, answer}; 503 without capacity, 504 when the node
// does not answer in time.
func (w *webFlow) serveIsolateSession(rw http.ResponseWriter, r *http.Request) {
	setViewerHeaders(rw.Header())
	if w.e.iso == nil || w.e.tickets == nil {
		rw.WriteHeader(http.StatusNotFound)
		return
	}
	var req struct {
		Ticket string `json:"ticket"`
		Offer  string `json:"offer"`
		Width  int    `json:"width"`
		Height int    `json:"height"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, maxViewerBody)).Decode(&req); err != nil || req.Offer == "" {
		rw.WriteHeader(http.StatusBadRequest)
		return
	}
	claims, err := w.e.tickets.redeem(req.Ticket, w.d.id, time.Now())
	if err != nil || claims.Tenant != w.tenant || !ticketForHost(claims.URL, w.host) {
		rw.WriteHeader(http.StatusForbidden)
		return
	}
	cmd := api.IsolationCommand{
		Tenant: claims.Tenant, DeviceID: claims.DeviceID, URL: claims.URL, Offer: req.Offer,
		Width: min(max(req.Width, minViewerW), maxViewerW), Height: min(max(req.Height, minViewerH), maxViewerH),
	}
	// The session's requests come back through this inspected path, so its Chromium must
	// trust the tenant's inspection root (#143). Without one the node falls back to its
	// -inspection-roots directory.
	if w.e.insp != nil {
		if ca, err := w.e.insp.ca(r.Context(), claims.Tenant); err == nil {
			cmd.InspectionRoot = ca.rootPEM()
		}
	}
	id, answer, err := w.e.iso.start(r.Context(), cmd, w.mediaAddr(), claims.Rule, w.host)
	switch {
	case errors.Is(err, errNoCapacity):
		w.record(policy.ActionBlock, ruleIsolateNoCapacity)
		rw.WriteHeader(http.StatusServiceUnavailable)
		return
	case errors.Is(err, errDeviceLimit):
		w.record(policy.ActionBlock, ruleIsolateDeviceLimit)
		rw.WriteHeader(http.StatusTooManyRequests)
		return
	case errors.Is(err, errAnswerTimeout):
		rw.WriteHeader(http.StatusGatewayTimeout)
		return
	case err != nil:
		rw.WriteHeader(http.StatusBadGateway)
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(rw).Encode(struct {
		Session string `json:"session"`
		Answer  string `json:"answer"`
	}{id, answer})
}

// serveIsolateEnd ends a session of this device ({session}); 204 whatever the ID, so the
// endpoint tells nothing about other sessions.
func (w *webFlow) serveIsolateEnd(rw http.ResponseWriter, r *http.Request) {
	setViewerHeaders(rw.Header())
	var req struct {
		Session string `json:"session"`
	}
	if w.e.iso != nil && json.NewDecoder(http.MaxBytesReader(rw, r.Body, maxViewerBody)).Decode(&req) == nil &&
		w.e.iso.owned(req.Session, w.d.id) {
		w.e.iso.stop(req.Session, "viewer-closed")
	}
	rw.WriteHeader(http.StatusNoContent)
}

// ticketForHost reports whether the ticket's URL is on host (the viewer's origin).
func ticketForHost(raw, host string) bool {
	u, err := url.Parse(raw)
	return err == nil && strings.EqualFold(u.Hostname(), host)
}

// recordIsolationSession writes the flow record of an ended isolation session.
func (e *Edge) recordIsolationSession(s *isoSession, _ string) {
	e.flows.add(api.FlowRecord{
		Start: s.start, End: time.Now(), Where: "edge", DeviceID: s.deviceID,
		Flow:     policy.Flow{Protocol: "udp", SrcIP: s.device.String(), DstIP: e.iso.relay.addr.String(), Domain: s.host},
		Decision: policy.Decision{Action: policy.ActionIsolate, RuleID: s.rule, Layer: LayerWeb, Log: true},
	})
}
