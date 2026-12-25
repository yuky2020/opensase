package isolation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/yuky2020/opensase/internal/certreturn"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

const (
	configWait    = 30 // seconds, long-poll of GET /v1/isolation/config
	minRetry      = 2 * time.Second
	maxRetry      = time.Minute
	minRenewRetry = 30 * time.Second
	maxRenewRetry = 10 * time.Minute
)

// Config configures an isolation node.
type Config struct {
	// ControlURL is the Control Plane base URL, optionally with "#sha256=<hex>" pinning a
	// certificate of its chain for the enrolment.
	ControlURL string
	// ProvisioningKey is the single-use node provisioning key, needed only to enrol.
	ProvisioningKey string
	StateDir        string
	Sessions        int    // concurrent sessions (default 2)
	Image           string // session image
	OCIRuntime      string // "" or "runsc"
	Seccomp         string // seccomp profile for session containers ("" runtime default)
	// InspectionRoots is a directory of <tenant>.pem web inspection roots that sessions of
	// that tenant trust (from `opensasectl inspection-ca`). Without one, HTTPS fails in sessions.
	InspectionRoots string
	Runtime         Runtime
	Version         string
	Logger          *slog.Logger
}

// Node is a running isolation node.
type Node struct {
	cfg  Config
	log  *slog.Logger
	base string
	id   *identity
	cp   *http.Client
	cpTr *swapTransport
	a    *agent
	etag string
}

// New loads the identity from StateDir, enrolling first if there is none.
func New(ctx context.Context, cfg Config) (*Node, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Sessions <= 0 {
		cfg.Sessions = DefaultSessions
	}
	if cfg.Runtime == nil || cfg.Image == "" {
		return nil, errors.New("isolation: container runtime and session image required")
	}
	u, err := url.Parse(cfg.ControlURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("isolation: control URL must be https://host[:port][#sha256=<hex>], got %q", cfg.ControlURL)
	}
	if err := ensureStateDir(cfg.StateDir); err != nil {
		return nil, err
	}
	n := &Node{cfg: cfg, log: cfg.Logger}
	id, err := loadIdentity(cfg.StateDir)
	switch {
	case err == nil:
	case errors.Is(err, os.ErrNotExist):
		if cfg.ProvisioningKey == "" {
			return nil, errors.New("isolation: not enrolled and no provisioning key (-provisioning-key-file or OPENSASE_ISOLATION_KEY)")
		}
		if id, err = enroll(ctx, u, cfg.ProvisioningKey, cfg.StateDir); err != nil {
			return nil, err
		}
		n.log.Info("isolation node enrolled", "node", id.nodeID)
	default:
		return nil, err
	}
	n.id = id
	u2 := *u
	u2.Fragment = ""
	n.base = strings.TrimRight(u2.String(), "/")
	n.cpTr = &swapTransport{}
	n.cpTr.cur.Store(newCPTransport(id))
	n.cp = &http.Client{Transport: n.cpTr}
	n.a = newAgent(n.log, cfg.Runtime, cfg.Sessions, cfg.StateDir)
	n.a.image, n.a.ociRuntime, n.a.seccomp, n.a.version = cfg.Image, cfg.OCIRuntime, cfg.Seccomp, cfg.Version
	n.a.trustRoots = cfg.InspectionRoots
	n.a.dial = edgeDialer(id.rootPool, id.cert.Load)
	return n, nil
}

// NodeID returns the enrolled node ID.
func (n *Node) NodeID() string { return n.id.nodeID }

// Run serves until ctx is done.
func (n *Node) Run(ctx context.Context) error {
	if err := n.a.prepare(ctx); err != nil {
		return err
	}
	if ii, ok := n.cfg.Runtime.(ImageInfo); ok {
		if v, built, err := ii.ChromiumInfo(ctx, n.cfg.Image); err == nil {
			n.a.chromium, n.a.chromiumAt = v, built
		} else {
			n.log.Warn("isolation: session image labels unreadable", "err", err)
		}
	}
	n.log.Info("isolation node starting", "node", n.id.nodeID, "control", n.base, "sessions", n.cfg.Sessions,
		"chromium", n.a.chromium, "certNotAfter", n.id.leaf().NotAfter.UTC().Format(time.RFC3339))
	if err := n.returnIfExpired(ctx); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.renewLoop(ctx)
	}()
	go n.a.watch(ctx)
	n.configLoop(ctx)
	n.a.closeAll(ctx)
	<-done
	n.cpTr.cur.Load().CloseIdleConnections()
	return nil
}

func renewAt(n *Node) time.Time {
	c := n.id.leaf()
	return c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore) / 2)
}

func (n *Node) renewLoop(ctx context.Context) {
	backoff := minRenewRetry
	for {
		leaf := n.id.leaf()
		if !sleepCtx(ctx, time.Until(renewAt(n))) {
			return
		}
		if err := n.renew(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			left := time.Until(leaf.NotAfter)
			if left <= 0 || errors.Is(err, certreturn.ErrFinal) || errors.Is(err, certreturn.ErrReadmit) {
				if err := certreturn.Loop(ctx, n.log, n.renew); err != nil {
					if ctx.Err() == nil {
						n.log.Error("the certificate cannot be replaced; enroll again with a new provisioning key", "err", err, "notAfter", leaf.NotAfter)
					}
					return
				}
				continue
			}
			d := min(backoff, max(left/2, time.Second))
			n.log.Warn("isolation: certificate renewal failed", "err", err, "retryIn", d.String())
			backoff = min(2*backoff, maxRenewRetry)
			if !sleepCtx(ctx, d) {
				return
			}
			continue
		}
		backoff = minRenewRetry
		if time.Until(renewAt(n)) <= 0 && !sleepCtx(ctx, minRenewRetry) {
			return
		}
	}
}

// swapTransport sends each request through the current Control Plane transport. renew replaces
// it, so requests after a renewal open new connections with the new certificate.
type swapTransport struct {
	cur atomic.Pointer[http.Transport]
}

func (s *swapTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return s.cur.Load().RoundTrip(r)
}

// newCPTransport is the mTLS transport to the Control Plane, presenting the node's current
// certificate.
func newCPTransport(id *identity) *http.Transport {
	return &http.Transport{
		TLSClientConfig: pqsession.Harden(&tls.Config{
			RootCAs:              id.rootPool,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return id.cert.Load(), nil },
			VerifyConnection:     pki.ExpectServer(pki.ServerControlPlane, ""),
		}),
		ForceAttemptHTTP2: true,
		MaxIdleConns:      4,
		IdleConnTimeout:   90 * time.Second,
	}
}

// returnIfExpired gets a new certificate before anything else if this one has expired, however
// long that takes: nothing works without it.
func (n *Node) returnIfExpired(ctx context.Context) error {
	if !time.Now().After(n.id.leaf().NotAfter) {
		return nil
	}
	n.log.Info("the certificate has expired; asking for a new one", "notAfter", n.id.leaf().NotAfter)
	err := certreturn.Loop(ctx, n.log, n.renew)
	if err == nil || ctx.Err() != nil {
		return nil
	}
	return fmt.Errorf("isolation: enroll again with a new provisioning key (remove %s): %w", n.cfg.StateDir, err)
}

// requestCert asks for a certificate with the current one, or on a return connection if that has
// expired (ADR-0074).
func (n *Node) requestCert(ctx context.Context, csr string, cur *x509.Certificate) (*api.RenewResponse, error) {
	req, resp := api.RenewRequest{CSRPEM: csr}, new(api.RenewResponse)
	if !time.Now().After(cur.NotAfter) {
		_, err := doJSON(ctx, n.cp, http.MethodPost, n.base+"/v1/isolation/renew", nil, req, resp)
		if err == nil {
			return resp, nil
		}
		if !certreturn.IsExpired(err) {
			return nil, fmt.Errorf("renew: %w", err)
		}
	}
	tr := newCPTransport(n.id)
	tr.TLSClientConfig, tr.ForceAttemptHTTP2, tr.DisableKeepAlives = certreturn.TLSConfig(tr.TLSClientConfig), false, true
	_, err := doJSON(ctx, &http.Client{Transport: tr}, http.MethodPost, n.base+"/v1/isolation/return", nil, req, resp)
	if err == nil {
		return resp, nil
	}
	var he *httpError
	if errors.As(err, &he) {
		err = errors.Join(certreturn.Refusal(he.Status, he.Body), err)
	} else if certreturn.IsTooOld(err) {
		err = errors.Join(certreturn.ErrFinal, err)
	}
	return nil, fmt.Errorf("return: %w", err)
}

// renew gets a certificate for a new key and hot-swaps it: new Control Plane and Edge
// connections use it. Edge links keep the old one until the Edge closes them at its expiry.
func (n *Node) renew(ctx context.Context) error {
	cur := n.id.leaf()
	key, csr, err := newKeyAndCSR(n.id.nodeID)
	if err != nil {
		return err
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := n.requestCert(rctx, csr, cur)
	if err != nil {
		return err
	}
	cert, err := checkRenewResponse(resp, key, cur, n.id)
	if err != nil {
		return err
	}
	if err := saveCert(n.cfg.StateDir, key, cert.Certificate); err != nil {
		return fmt.Errorf("renew: persist: %w", err)
	}
	n.id.cert.Store(cert)
	// A fresh transport: the config long poll keeps the old connection busy, so closing idle
	// connections would leave it, and its old certificate, in use (the Control Plane refuses
	// the previous serial outside renewal).
	old := n.cpTr.cur.Swap(newCPTransport(n.id))
	old.CloseIdleConnections()
	time.AfterFunc(2*time.Duration(configWait)*time.Second, old.CloseIdleConnections) // after the poll in flight
	n.log.Info("isolation node certificate renewed", "notAfter", cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

func (n *Node) configLoop(ctx context.Context) {
	backoff := minRetry
	for ctx.Err() == nil {
		cfg, changed, err := n.pollConfig(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var he *httpError
			if errors.As(err, &he) && (he.Status == http.StatusForbidden || he.Status == http.StatusUnauthorized) {
				n.log.Error("control plane refused the isolation node (revoked?)", "status", he.Status)
				n.a.setEdges(ctx, nil)
			} else {
				n.log.Warn("isolation: config poll failed", "err", err, "retryIn", backoff.String())
			}
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(2*backoff, maxRetry)
			continue
		}
		backoff = minRetry
		if changed {
			n.a.setEdges(ctx, cfg.Edges)
			n.log.Info("isolation: config applied", "edges", len(cfg.Edges))
		}
	}
}

// pollConfig long-polls GET /v1/isolation/config with If-None-Match.
func (n *Node) pollConfig(ctx context.Context) (api.IsolationNodeConfig, bool, error) {
	hdr := http.Header{}
	u := n.base + "/v1/isolation/config"
	if n.etag != "" {
		hdr.Set("If-None-Match", n.etag)
		u += "?wait=" + strconv.Itoa(configWait)
	}
	pctx, cancel := context.WithTimeout(ctx, (configWait+15)*time.Second)
	defer cancel()
	var cfg api.IsolationNodeConfig
	resp, err := doJSON(pctx, n.cp, http.MethodGet, u, hdr, nil, &cfg)
	if err != nil {
		return cfg, false, err
	}
	if resp.StatusCode == http.StatusNotModified {
		return cfg, false, nil
	}
	if cfg.NodeID != "" && cfg.NodeID != n.id.nodeID {
		return cfg, false, fmt.Errorf("config for node %q", cfg.NodeID)
	}
	n.etag = resp.Header.Get("ETag")
	return cfg, true, nil
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
