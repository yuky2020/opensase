package controlplane

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
)

const (
	exportTickInterval = 5 * time.Second
	exportSendTimeout  = 15 * time.Second
	exportDialTimeout  = 10 * time.Second
	exportBatchSize    = 500
	exportMaxBatches   = 20 // per stream and tick: up to 10000 events every 5 s
	exportMinBackoff   = 5 * time.Second
	exportMaxBackoff   = 5 * time.Minute
	exportMaxErrLen    = 200
	exportMaxRun       = 30 * time.Second // one destination's turn; the rest waits for the next tick
	exportMaxParallel  = 16
	exportMaxPerTenant = 2
)

var (
	errExportAddrDisallowed = errors.New("export destination resolves to a non-allowed address")
	errExportBadCA          = errors.New("tls: invalid CA certificate")
	awsIMDSv6               = netip.MustParseAddr("fd00:ec2::254")
)

type exportHTTPError struct {
	code int
}

func (e *exportHTTPError) Error() string {
	return fmt.Sprintf("HTTP %d", e.code)
}

type destBackoff struct {
	delay time.Duration
	until time.Time
}

type exportShipper struct {
	mu          sync.Mutex
	backoff     map[string]destBackoff
	lastDropped map[string]int64
	running     map[string]string // destination ID to tenant ID
	next        int               // where the next tick starts in the list, so that all get a turn
}

// start reserves a slot for a destination, unless it is still sending or its tenant or the
// server is at the limit. done gives the slot back.
func (e *exportShipper) start(destID, tenantID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, busy := e.running[destID]; busy || len(e.running) >= exportMaxParallel {
		return false
	}
	n := 0
	for _, t := range e.running {
		if t == tenantID {
			n++
		}
	}
	if n >= exportMaxPerTenant {
		return false
	}
	e.running[destID] = tenantID
	return true
}

func (e *exportShipper) done(destID string) {
	e.mu.Lock()
	delete(e.running, destID)
	e.mu.Unlock()
}

func newExportShipper() *exportShipper {
	return &exportShipper{
		backoff:     make(map[string]destBackoff),
		lastDropped: make(map[string]int64),
		running:     make(map[string]string),
	}
}

func (e *exportShipper) ready(destID string, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	b, ok := e.backoff[destID]
	if !ok {
		return true
	}
	return !now.Before(b.until)
}

func (e *exportShipper) fail(destID string, now time.Time) time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	b := e.backoff[destID]
	if b.delay <= 0 {
		b.delay = exportMinBackoff
	} else {
		b.delay = min(b.delay*2, exportMaxBackoff)
	}
	b.until = now.Add(b.delay)
	e.backoff[destID] = b
	return b.delay
}

func (e *exportShipper) succeed(destID string) {
	e.mu.Lock()
	delete(e.backoff, destID)
	e.mu.Unlock()
}

func (e *exportShipper) reset(destID string) {
	e.succeed(destID)
}

func (e *exportShipper) forget(destID string) {
	e.mu.Lock()
	delete(e.backoff, destID)
	prefix := destID + "\x00"
	for k := range e.lastDropped {
		if strings.HasPrefix(k, prefix) {
			delete(e.lastDropped, k)
		}
	}
	e.mu.Unlock()
}

func (e *exportShipper) observeDropped(destID, stream string, dropped int64) int64 {
	key := destID + "\x00" + stream
	e.mu.Lock()
	defer e.mu.Unlock()
	prev := e.lastDropped[key]
	if dropped <= prev {
		if dropped < prev {
			e.lastDropped[key] = dropped
		}
		return 0
	}
	e.lastDropped[key] = dropped
	return dropped - prev
}

// checkExportAddr checks a resolved destination IP against the ADR-0042 address policy.
// Loopback, link-local (including 169.254.169.254), multicast, unspecified and fd00:ec2::254
// are always refused; RFC 1918, RFC 4193 and CGNAT are refused unless allowPrivate is true.
func checkExportAddr(a netip.Addr, allowPrivate bool) error {
	if !a.IsValid() {
		return errExportAddrDisallowed
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a == awsIMDSv6 {
		return errExportAddrDisallowed
	}
	if !allowPrivate && (a.IsPrivate() || isCGNAT(a)) {
		return errExportAddrDisallowed
	}
	return nil
}

func (s *Server) exportDialer(timeout time.Duration) *net.Dialer {
	guard := s.exportGuard
	if guard == nil {
		allowPrivate := s.cfg.ExportAllowPrivate
		guard = func(a netip.Addr) error {
			return checkExportAddr(a, allowPrivate)
		}
	}
	return &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return errExportAddrDisallowed
			}
			return guard(ap.Addr())
		},
	}
}

func (s *Server) sendExportBatch(ctx context.Context, d store.ExportDestination, events []api.ExportEvent) error {
	switch d.Kind {
	case api.ExportKindWebhook:
		return s.sendWebhook(ctx, d, events)
	case api.ExportKindSyslog:
		return s.sendSyslog(ctx, d, events)
	default:
		return fmt.Errorf("unknown export kind %q", d.Kind)
	}
}

func (s *Server) sendWebhook(ctx context.Context, d store.ExportDestination, events []api.ExportEvent) error {
	u, err := url.Parse(d.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("invalid webhook URL")
	}
	var body bytes.Buffer
	for _, ev := range events {
		b, err := json.Marshal(ev)
		if err != nil {
			return fmt.Errorf("marshal event: %w", err)
		}
		body.Write(b)
		body.WriteByte('\n')
	}
	payload := body.Bytes()

	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         s.exportDialer(exportDialTimeout).DialContext,
		TLSHandshakeTimeout: exportDialTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: u.Hostname(),
			RootCAs:    s.exportRootCAs,
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   exportSendTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(s.now().Unix(), 10)
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("User-Agent", "OpenSASE-Export/1")
	req.Header.Set("X-OpenSASE-Timestamp", ts)
	if d.Authorization != "" {
		req.Header.Set("Authorization", d.Authorization)
	}
	if d.SigningSecret != "" {
		mac := hmac.New(sha256.New, []byte(d.SigningSecret))
		mac.Write([]byte(ts))
		mac.Write([]byte("."))
		mac.Write(payload)
		req.Header.Set("X-OpenSASE-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := client.Do(req) //nolint:gosec // G704: destination IP is checked by exportDialer after DNS resolution
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &exportHTTPError{code: resp.StatusCode}
	}
	return nil
}

func (s *Server) sendSyslog(ctx context.Context, d store.ExportDestination, events []api.ExportEvent) error {
	host, _, err := net.SplitHostPort(d.Address)
	if err != nil {
		return errors.New("invalid syslog address")
	}
	var roots *x509.CertPool
	if d.CAPEM != "" {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(d.CAPEM)) {
			return errExportBadCA
		}
	} else {
		roots = s.exportRootCAs
	}

	hostname := syslogHostname()
	var buf bytes.Buffer
	for _, ev := range events {
		frame, err := formatSyslogFrame(hostname, ev)
		if err != nil {
			return err
		}
		buf.Write(frame)
	}

	dialer := &tls.Dialer{
		NetDialer: s.exportDialer(exportDialTimeout),
		Config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
			RootCAs:    roots,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", d.Address)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(exportSendTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	_, err = conn.Write(buf.Bytes())
	return err
}

func syslogHostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "-"
	}
	h = strings.TrimSpace(h)
	if h == "" {
		return "-"
	}
	var b strings.Builder
	for i := 0; i < len(h) && b.Len() < 255; i++ {
		c := h[i]
		if c < 33 || c > 126 {
			b.WriteByte('_')
		} else {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

func syslogSeverity(ev api.ExportEvent) int {
	switch ev.Type {
	case "flow":
		var f struct {
			Decision struct {
				Action policy.Action `json:"action"`
			} `json:"decision"`
		}
		if json.Unmarshal(ev.Event, &f) == nil && f.Decision.Action == policy.ActionBlock {
			return 4
		}
	case "audit":
		var a struct {
			Status int `json:"status"`
		}
		if json.Unmarshal(ev.Event, &a) == nil && a.Status >= 400 {
			return 4
		}
	}
	return 6
}

func formatSyslogFrame(hostname string, ev api.ExportEvent) ([]byte, error) {
	payload, err := json.Marshal(ev)
	if err != nil {
		return nil, fmt.Errorf("marshal event: %w", err)
	}
	pri := 16*8 + syslogSeverity(ev)
	msgid := ev.Type
	if msgid == "" {
		msgid = "-"
	}
	ts := ev.At.UTC().Format("2006-01-02T15:04:05.000Z")
	msg := fmt.Sprintf("<%d>1 %s %s opensase - %s - %s", pri, ts, hostname, msgid, payload)
	return []byte(fmt.Sprintf("%d %s", len(msg), msg)), nil
}

// sanitizeExportError turns a transport or protocol error into a short message safe to store
// in ExportStatus.LastError and return from the test endpoint. It never includes URLs,
// credentials, headers or response bodies.
func sanitizeExportError(err error) string {
	if err == nil {
		return ""
	}
	var msg string
	var he *exportHTTPError
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	var rh tls.RecordHeaderError
	var ae tls.AlertError
	var cve *tls.CertificateVerificationError
	var dnsErr *net.DNSError
	var opErr *net.OpError
	var netErr net.Error

	switch {
	case errors.As(err, &he):
		msg = he.Error()
	case errors.Is(err, errExportAddrDisallowed):
		msg = errExportAddrDisallowed.Error()
	case errors.Is(err, errExportBadCA):
		msg = errExportBadCA.Error()
	case errors.Is(err, context.DeadlineExceeded):
		msg = "connect: timeout"
	case errors.Is(err, context.Canceled):
		msg = "connect: canceled"
	case errors.As(err, &ua):
		msg = "tls: certificate verify failed (unknown authority)"
	case errors.As(err, &hn):
		msg = "tls: certificate verify failed (hostname mismatch)"
	case errors.As(err, &ci):
		msg = "tls: certificate verify failed"
	case errors.As(err, &cve):
		msg = "tls: certificate verify failed"
	case errors.As(err, &rh):
		msg = "tls: invalid TLS record"
	case errors.As(err, &ae):
		msg = "tls: " + ae.Error()
	case errors.As(err, &dnsErr):
		switch {
		case dnsErr.IsTimeout:
			msg = "connect: dns timeout"
		case dnsErr.IsNotFound:
			msg = "connect: host not found"
		default:
			msg = "connect: dns lookup failed"
		}
	case errors.As(err, &netErr) && netErr.Timeout():
		msg = "connect: timeout"
	case errors.As(err, &opErr):
		switch {
		case errors.Is(opErr, syscall.ECONNREFUSED):
			msg = "connect: connection refused"
		case errors.Is(opErr, syscall.ECONNRESET):
			msg = "connect: connection reset"
		case errors.Is(opErr, syscall.EHOSTUNREACH):
			msg = "connect: host unreachable"
		case errors.Is(opErr, syscall.ENETUNREACH):
			msg = "connect: network unreachable"
		case errors.Is(opErr, io.EOF), errors.Is(opErr, io.ErrUnexpectedEOF):
			msg = "connect: unexpected EOF"
		case opErr.Op != "":
			msg = "connect: " + opErr.Op + " failed"
		default:
			msg = "connect: network error"
		}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		msg = "connect: unexpected EOF"
	default:
		// Unwrap url.Error so its URL never appears in the error text.
		inner := err
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil {
			inner = ue.Err
		}
		lower := strings.ToLower(inner.Error())
		switch {
		case strings.Contains(lower, "x509:") || strings.Contains(lower, "certificate"):
			msg = "tls: certificate verify failed"
		case strings.Contains(lower, "tls:"):
			msg = "tls: handshake failed"
		default:
			msg = "delivery failed"
		}
	}

	msg = strings.NewReplacer("\r", " ", "\n", " ").Replace(msg)
	if len(msg) > exportMaxErrLen {
		msg = msg[:exportMaxErrLen]
	}
	return msg
}

// exportLoop ships pending flow and audit rows to enabled export destinations on the leader
// replica (ADR-0042).
func (s *Server) exportLoop(ctx context.Context) {
	t := time.NewTicker(exportTickInterval)
	defer t.Stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !s.cfg.Store.IsLeader() {
			continue
		}
		s.shipAll(ctx, &wg)
	}
}

// shipAll starts one goroutine per destination that has a free slot and does not wait for
// them: a slow destination delays only itself, not the exports of other tenants.
func (s *Server) shipAll(ctx context.Context, wg *sync.WaitGroup) {
	dests, err := s.cfg.Store.ListEnabledExportDestinations(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.WarnContext(ctx, "list enabled export destinations failed", "err", err)
		}
		return
	}
	first := s.exportShip.next
	for i := range dests {
		k := (first + i) % len(dests)
		d := dests[k]
		if ctx.Err() != nil {
			return
		}
		if !s.exportShip.ready(d.ID, s.now()) || !s.exportShip.start(d.ID, d.TenantID) {
			continue
		}
		s.exportShip.next = k + 1
		wg.Go(func() {
			defer s.exportShip.done(d.ID)
			s.shipDestination(ctx, d)
		})
	}
}

func (s *Server) shipDestination(ctx context.Context, d store.ExportDestination) {
	began := time.Now()
	for _, stream := range d.Streams {
		// Drain up to exportMaxBatches full batches per tick, so a busy tenant is not
		// limited to one batch every exportTickInterval.
		for batch := 0; batch < exportMaxBatches; batch++ {
			if ctx.Err() != nil || time.Since(began) > exportMaxRun {
				return
			}
			lastID, _, dropped, err := s.cfg.Store.ExportCursor(ctx, d.ID, stream)
			if errors.Is(err, store.ErrNotFound) {
				break
			}
			if err != nil {
				if ctx.Err() == nil {
					s.log.WarnContext(ctx, "read export cursor failed", "id", d.ID, "kind", d.Kind, "stream", stream, "err", err)
				}
				return
			}
			if delta := s.exportShip.observeDropped(d.ID, stream, dropped); delta > 0 {
				s.obs.exportEvents.Add(uint64(delta), d.Kind, "dropped") //nolint:gosec // G115: delta > 0
			}

			var rows []store.ExportRow
			var evType string
			switch stream {
			case api.ExportStreamFlows:
				evType = "flow"
				rows, err = s.cfg.Store.FlowRowsAfter(ctx, d.TenantID, lastID, exportBatchSize)
			case api.ExportStreamAudit:
				evType = "audit"
				rows, err = s.cfg.Store.AuditRowsAfter(ctx, d.TenantID, lastID, exportBatchSize)
			default:
				// Unknown stream (validated on write): rows stay empty and the loop stops below.
			}
			if err != nil {
				if ctx.Err() == nil {
					s.log.WarnContext(ctx, "read export rows failed", "id", d.ID, "kind", d.Kind, "stream", stream, "err", err)
				}
				return
			}
			if len(rows) == 0 {
				break
			}

			events := make([]api.ExportEvent, len(rows))
			for i, r := range rows {
				events[i] = api.ExportEvent{
					Type:   evType,
					Tenant: d.TenantID,
					ID:     r.ID,
					At:     r.At.UTC(),
					Event:  json.RawMessage(r.JSON),
				}
			}

			sendCtx, cancel := context.WithTimeout(ctx, exportSendTimeout)
			sendErr := s.sendExportBatch(sendCtx, d, events)
			cancel()

			if sendErr != nil {
				s.obs.exportEvents.Add(uint64(len(events)), d.Kind, "failed")
				msg := sanitizeExportError(sendErr)
				if err := s.cfg.Store.SetExportError(ctx, d.ID, msg, s.now().UTC()); err != nil && !errors.Is(err, store.ErrNotFound) && ctx.Err() == nil {
					s.log.WarnContext(ctx, "store export error failed", "id", d.ID, "kind", d.Kind, "err", err)
				}
				delay := s.exportShip.fail(d.ID, s.now())
				s.log.WarnContext(ctx, "export delivery failed", "id", d.ID, "kind", d.Kind, "stream", stream, "err", msg, "backoff", delay)
				return
			}

			if err := s.cfg.Store.AdvanceExportCursor(ctx, d.ID, stream, rows[len(rows)-1].ID, int64(len(rows))); err != nil {
				if !errors.Is(err, store.ErrNotFound) && ctx.Err() == nil {
					s.log.WarnContext(ctx, "advance export cursor failed", "id", d.ID, "kind", d.Kind, "stream", stream, "err", err)
				}
				return
			}
			if err := s.cfg.Store.SetExportSuccess(ctx, d.ID, s.now().UTC()); err != nil && !errors.Is(err, store.ErrNotFound) && ctx.Err() == nil {
				s.log.WarnContext(ctx, "store export success failed", "id", d.ID, "kind", d.Kind, "err", err)
			}
			s.exportShip.succeed(d.ID)
			s.obs.exportEvents.Add(uint64(len(events)), d.Kind, "sent")
			if len(rows) < exportBatchSize {
				break
			}
		}
	}
}
