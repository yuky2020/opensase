package edge

import (
	"crypto/ed25519"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/yuky2020/opensase/internal/isolation"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Remote browser isolation (ADR-0059). The Edge offers an isolated browser on the page that
// read-only browsing shows. The link points at isolatePath on the same host, so it can only be
// followed on a connection the Edge inspects for this device; the Edge answers it with a
// redirect to the isolation node carrying a fresh ticket.
//
// CONTRACT-CHANGE-REQUEST: an `isolate` outcome for web rules and categories in
// pkg/policy/types.go (ADR-0057 "Fit with policy"), so the Edge can send top-level navigations
// to isolation directly instead of only from the read-only page.

// IsolationConfig is how the Edge reaches an isolation node.
type IsolationConfig struct {
	// NodeURL is the node's base URL, such as https://isolation.example.com:8445.
	NodeURL string
	// Key signs tickets; the node trusts its public half.
	Key ed25519.PrivateKey
}

const (
	isolatePath = "/.well-known/opensase-isolate"
	// isolationTicketTTL is how long a ticket from the Edge is valid: one redirect.
	isolationTicketTTL = time.Minute
	// isolationPerMinute is how many isolated sessions a device may ask for in a minute.
	isolationPerMinute = 6

	ruleIsolateTicket  = "isolate:ticket"
	ruleIsolateRefused = "isolate:refused"
)

// isolationLink is the link of the read-only page for request r, or "" when isolation is not
// configured. The target is the page the user was reading: the request itself for a GET
// navigation, else the Referer on this host, else the site's root.
func (w *webFlow) isolationLink(r *http.Request) string {
	if w.e.cfg.Isolation == nil || r == nil {
		return ""
	}
	target := w.isolationTarget(r)
	if target == "" {
		return ""
	}
	return isolatePath + "?u=" + url.QueryEscape(target)
}

func (w *webFlow) isolationTarget(r *http.Request) string {
	scheme := w.scheme
	if scheme == "" {
		scheme = "https"
	}
	root := scheme + "://" + w.host + "/"
	if r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document" {
		u := url.URL{Scheme: scheme, Host: w.host, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
		return u.String()
	}
	if ref, err := url.Parse(r.Referer()); err == nil && (ref.Scheme == "https" || ref.Scheme == "http") && normHost(ref.Host) == w.host {
		u := url.URL{Scheme: ref.Scheme, Host: w.host, Path: ref.Path, RawQuery: ref.RawQuery}
		return u.String()
	}
	return root
}

// isolate answers the link of the read-only page: a user's click (not a script, not a
// sub-request) on a site that is read-only for this device gets a ticket for that site.
func (w *webFlow) isolate(rw http.ResponseWriter, r *http.Request) {
	iso := w.e.cfg.Isolation
	if iso == nil {
		blockPage(rw, http.StatusNotFound, w.host, "isolated browsing is not set up")
		return
	}
	// Fetch metadata cannot be set by page scripts: only a navigation the user started gets
	// a ticket, so a hostile page cannot mint tickets for itself.
	if r.Method != http.MethodGet || r.Header.Get("Sec-Fetch-Mode") != "navigate" ||
		r.Header.Get("Sec-Fetch-Dest") != "document" || r.Header.Get("Sec-Fetch-User") != "?1" {
		w.block(ruleIsolateRefused, r.URL.Path)
		blockPage(rw, http.StatusForbidden, w.host, "open the isolated browser from the link on the read-only page")
		return
	}
	target, err := url.Parse(r.URL.Query().Get("u"))
	if err != nil || (target.Scheme != "https" && target.Scheme != "http") || normHost(target.Host) != w.host || target.User != nil {
		w.block(ruleIsolateRefused, r.URL.Path)
		blockPage(rw, http.StatusBadRequest, w.host, "the isolated browser can only open this site")
		return
	}
	// Only a site that policy makes read-only: isolation is a safer way to read it, not a
	// way around a block or an allow.
	if ro := w.readOnly(w.c.WebDecide(w.host, http.MethodGet, target.Path)); ro == "" {
		w.block(ruleIsolateRefused, r.URL.Path)
		blockPage(rw, http.StatusForbidden, w.host, "this site is not one your organisation opens in isolation")
		return
	}
	if !w.e.isoLimit.allow(w.d.id, time.Now()) {
		w.block(ruleIsolateRefused, r.URL.Path)
		blockPage(rw, http.StatusTooManyRequests, w.host, "too many isolated browser sessions; wait a minute")
		return
	}
	t, err := isolation.IssueTicketOpts(iso.Key, isolation.Ticket{
		Tenant: w.tenant, Device: w.d.id, URL: target.String(), ReadOnly: true,
	}, time.Now(), isolationTicketTTL)
	if err != nil {
		w.e.log.Warn("isolation ticket", "err", err)
		blockPage(rw, http.StatusInternalServerError, w.host, "the isolated browser is not available")
		return
	}
	w.record(policy.ActionAllow, ruleIsolateTicket)
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(rw, r, isolation.OpenURL(iso.NodeURL, t), http.StatusSeeOther)
}

// isolationLimiter counts ticket requests per device in fixed one-minute windows.
type isolationLimiter struct {
	mu   sync.Mutex
	seen map[string]isolationWindow
}

type isolationWindow struct {
	start time.Time
	n     int
}

func (l *isolationLimiter) allow(device string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = make(map[string]isolationWindow)
	}
	if len(l.seen) > 100000 {
		for d, w := range l.seen {
			if now.Sub(w.start) >= time.Minute {
				delete(l.seen, d)
			}
		}
	}
	w := l.seen[device]
	if now.Sub(w.start) >= time.Minute {
		w = isolationWindow{start: now}
	}
	if w.n >= isolationPerMinute {
		return false
	}
	w.n++
	l.seen[device] = w
	return true
}
