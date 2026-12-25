package desktop

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/yuky2020/opensase/internal/clientnet"
)

// fakeDevice implements tun.Device for testing.
type fakeDevice struct {
	closed bool
}

func (f *fakeDevice) File() *os.File                         { return nil }
func (f *fakeDevice) Read([][]byte, []int, int) (int, error) { return 0, io.EOF }
func (f *fakeDevice) Write([][]byte, int) (int, error)       { return 0, nil }
func (f *fakeDevice) BatchSize() int                         { return 1 }
func (f *fakeDevice) Name() (string, error)                  { return "fake0", nil }
func (f *fakeDevice) Events() <-chan tun.Event               { return nil }
func (f *fakeDevice) Close() error                           { f.closed = true; return nil }
func (f *fakeDevice) MTU() (int, error)                      { return 1420, nil }

type fakeEngine struct {
	mu                  sync.Mutex
	localNets           []netip.Prefix
	enrolled            bool
	killSwitchOff       bool
	statusJSON          string
	flowsJSON           string
	snapJSON            string
	tcJSON              string
	enrollCalls         int
	lastURL             string
	lastKey             string
	lastName            string
	enrollErr           error
	startCalls          int
	stopCalls           int
	postureCalls        int
	lastPosture         string
	postureErr          error
	reauthCalls         int
	lastReturnTo        string
	reauthURL           string
	reauthErr           error
	completeReauthCalls int
	lastReauthCode      string
	completeReauthErr   error
	transport           string
	netChanges          int
	updateReports       []string
	reportUpdateErr     error
}

func (f *fakeEngine) Snapshot() string { return f.snapJSON }

func (f *fakeEngine) NetworkChanged(context.Context) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netChanges++
}

func (f *fakeEngine) Transport() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.transport == "" {
		return "auto"
	}
	return f.transport
}

func (f *fakeEngine) SetTransport(mode string) error {
	if mode != "auto" && mode != "tcp" {
		return errors.New("transport must be auto or tcp")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.transport = mode
	return nil
}

func (f *fakeEngine) IsEnrolled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.enrolled
}

func (f *fakeEngine) Enroll(controlURL, provisioningKey, deviceName string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enrollCalls++
	f.lastURL = controlURL
	f.lastKey = provisioningKey
	f.lastName = deviceName
	if f.enrollErr != nil {
		return f.enrollErr
	}
	f.enrolled = true
	return nil
}

func (f *fakeEngine) Unenroll() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enrolled = false
	return nil
}

func (f *fakeEngine) TunnelConfig() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tcJSON == "" {
		return `{"ipv4":"100.64.0.2","ipv6":"fd00::2","dns":["100.64.0.1"],"mtu":1420}`, nil
	}
	return f.tcJSON, nil
}

func (f *fakeEngine) StartDevice(dev tun.Device, networkType string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startCalls++
	return nil
}

func (f *fakeEngine) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls++
}

func (f *fakeEngine) Status() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusJSON == "" {
		return `{"state":"connected","enrolled":true,"deviceId":"dev-1"}`
	}
	return f.statusJSON
}

func (f *fakeEngine) RecentFlows(limit int) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.flowsJSON == "" {
		return `[{"where":"device","deviceId":"dev-1"}]`
	}
	return f.flowsJSON
}

func (f *fakeEngine) KillSwitch() bool { return !f.killSwitchOff }

func (f *fakeEngine) LocalNetworks() []netip.Prefix {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.localNets
}

func (f *fakeEngine) LocalNames() ([]string, bool) { return nil, false }

func (f *fakeEngine) BypassHosts() []string {
	return []string{"cp.example.com", "edge.example.com"}
}

func (f *fakeEngine) SetPosture(postureJSON string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.postureCalls++
	f.lastPosture = postureJSON
	return f.postureErr
}

func (f *fakeEngine) SetSocketMark(uint32) {}

func (f *fakeEngine) StartReauth(returnTo string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reauthCalls++
	f.lastReturnTo = returnTo
	if f.reauthErr != nil {
		return "", f.reauthErr
	}
	if f.reauthURL != "" {
		return f.reauthURL, nil
	}
	return "https://cp.example.com/v1/device/reauth/start?id=req-1", nil
}

func (f *fakeEngine) CompleteReauth(code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.completeReauthCalls++
	f.lastReauthCode = code
	return f.completeReauthErr
}

func (f *fakeEngine) ReportUpdate(statusJSON string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updateReports = append(f.updateReports, statusJSON)
	return f.reportUpdateErr
}

func (f *fakeEngine) setStatus(statusJSON string) {
	f.mu.Lock()
	f.statusJSON = statusJSON
	f.mu.Unlock()
}

func (f *fakeEngine) reportedUpdates() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.updateReports))
	copy(out, f.updateReports)
	return out
}

type fakeNetManager struct {
	mu          sync.Mutex
	createCalls int
	configCalls int
	undoCalls   int
	createErr   error
	configErr   error
	failConfigs int // the next Configure calls that fail
	holds       int // kill switch copies installed and not released
	holdCalls   int
	updateHolds []time.Duration // limits of HoldForUpdate, with undoCalls still at holdUndos
	holdUndos   int
	released    int // ReleaseUpdateHold calls
	lastCfg     clientnet.Config
	onUndo      func()
	gateways    clientnet.Gateways
	changed     func() // set by WatchNetwork
}

func (m *fakeNetManager) ResolveBypass(_ context.Context, hosts []string) []netip.Addr {
	out := make([]netip.Addr, len(hosts))
	for i := range hosts {
		out[i] = netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
	}
	return out
}

func (m *fakeNetManager) Gateways(context.Context, string) clientnet.Gateways {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gateways
}

func (m *fakeNetManager) WatchNetwork(ctx context.Context, changed func()) error {
	m.mu.Lock()
	m.changed = changed
	m.mu.Unlock()
	<-ctx.Done()
	return nil
}

func (m *fakeNetManager) CreateTUN(name string, mtu int) (tun.Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.createCalls++
	if m.createErr != nil {
		return nil, m.createErr
	}
	return &fakeDevice{}, nil
}

func (m *fakeNetManager) Configure(ctx context.Context, dev tun.Device, c clientnet.Config, log *slog.Logger) (func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.configCalls++
	m.lastCfg = c
	if m.configErr != nil {
		return nil, m.configErr
	}
	if m.failConfigs > 0 {
		m.failConfigs--
		return nil, errors.New("boom")
	}
	onUndo := m.onUndo
	return func() {
		m.mu.Lock()
		m.undoCalls++
		m.mu.Unlock()
		if onUndo != nil {
			onUndo()
		}
	}, nil
}

func (m *fakeNetManager) HoldForUpdate(_ context.Context, _ string, _ clientnet.Config, limit time.Duration, _ *slog.Logger) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updateHolds = append(m.updateHolds, limit)
	m.holdUndos = m.undoCalls
	return nil
}

func (m *fakeNetManager) ReleaseUpdateHold(context.Context, string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.released++
	return nil
}

func (m *fakeNetManager) HoldKillSwitch(context.Context, clientnet.Config, *slog.Logger) (func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.holds++
	m.holdCalls++
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.holds--
	}, nil
}

func setupTestDaemon(t *testing.T, eng *fakeEngine, netMgr *fakeNetManager) *Daemon {
	t.Helper()
	if eng == nil {
		eng = &fakeEngine{enrolled: true}
	}
	if netMgr == nil {
		netMgr = &fakeNetManager{}
	}
	d, err := NewDaemon(Config{
		StateDir:       t.TempDir(),
		SocketGroup:    "",
		TUNName:        "test-tun0",
		NetworkType:    "ethernet",
		Logger:         slog.New(slog.DiscardHandler),
		Engine:         eng,
		NetworkManager: netMgr,
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	return d
}

func TestStatus(t *testing.T) {
	eng := &fakeEngine{enrolled: true, statusJSON: `{"state":"connected","edge":"edge-1"}`}
	d := setupTestDaemon(t, eng, nil)

	req := httptest.NewRequest(http.MethodGet, "http://localhost/v1/status", nil)
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("code %d: %s", w.Code, w.Body.String())
	}

	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if m["connected"] != false {
		t.Errorf("expected connected=false, got %v", m["connected"])
	}
	if m["edge"] != "edge-1" {
		t.Errorf("expected edge=edge-1, got %v", m["edge"])
	}
}

func TestConnectDisconnectIdempotent(t *testing.T) {
	eng := &fakeEngine{enrolled: true}
	netMgr := &fakeNetManager{}
	d := setupTestDaemon(t, eng, netMgr)

	// First connect
	req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/connect", nil)
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("connect 1 failed: %d: %s", w.Code, w.Body.String())
	}
	if !d.IsConnected() {
		t.Errorf("expected connected=true")
	}
	if netMgr.createCalls != 1 || netMgr.configCalls != 1 {
		t.Fatalf("expected 1 create and 1 config call, got %d, %d", netMgr.createCalls, netMgr.configCalls)
	}

	// Second connect (idempotent)
	req2 := httptest.NewRequest(http.MethodPost, "http://localhost/v1/connect", nil)
	w2 := httptest.NewRecorder()
	d.Handler().ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("connect 2 failed: %d: %s", w2.Code, w2.Body.String())
	}
	if netMgr.createCalls != 1 || netMgr.configCalls != 1 {
		t.Fatalf("expected create and config calls to remain 1, got %d, %d", netMgr.createCalls, netMgr.configCalls)
	}

	// First disconnect
	req3 := httptest.NewRequest(http.MethodPost, "http://localhost/v1/disconnect", nil)
	w3 := httptest.NewRecorder()
	d.Handler().ServeHTTP(w3, req3)
	if w3.Code != http.StatusOK {
		t.Fatalf("disconnect 1 failed: %d: %s", w3.Code, w3.Body.String())
	}
	if d.IsConnected() {
		t.Errorf("expected connected=false")
	}
	if netMgr.undoCalls != 1 || eng.stopCalls != 1 {
		t.Fatalf("expected 1 undo and 1 stop call, got %d, %d", netMgr.undoCalls, eng.stopCalls)
	}

	// Second disconnect (idempotent)
	req4 := httptest.NewRequest(http.MethodPost, "http://localhost/v1/disconnect", nil)
	w4 := httptest.NewRecorder()
	d.Handler().ServeHTTP(w4, req4)
	if w4.Code != http.StatusOK {
		t.Fatalf("disconnect 2 failed: %d: %s", w4.Code, w4.Body.String())
	}
	if netMgr.undoCalls != 1 || eng.stopCalls != 1 {
		t.Fatalf("expected undo and stop calls to remain 1, got %d, %d", netMgr.undoCalls, eng.stopCalls)
	}
}

func TestEnrollRefusedWhileConnected(t *testing.T) {
	eng := &fakeEngine{enrolled: true}
	d := setupTestDaemon(t, eng, nil)

	// Connect first
	if err := d.Connect(context.Background()); err != nil {
		t.Fatalf("connect: %v", err)
	}

	body := `{"controlUrl":"https://cp:8443","provisioningKey":"secret-key","deviceName":"test-dev"}`
	req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/enroll", strings.NewReader(body)).WithContext(withAdminOpAllowed(context.Background(), true))
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict, got %d: %s", w.Code, w.Body.String())
	}
}

func TestEnrollPassesValuesAndKeyNeverAppearsInResponses(t *testing.T) {
	secretKey := "super-secret-provisioning-key-XYZ"
	eng := &fakeEngine{
		enrolled:  false,
		enrollErr: fmt.Errorf("upstream rejected key %s during enrollment", secretKey),
	}
	d := setupTestDaemon(t, eng, nil)

	body := fmt.Sprintf(`{"controlUrl":"https://cp:8443","provisioningKey":%q,"deviceName":"my-laptop"}`, secretKey)
	req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/enroll", strings.NewReader(body)).WithContext(withAdminOpAllowed(context.Background(), true))
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request, got %d: %s", w.Code, w.Body.String())
	}

	respStr := w.Body.String()
	if strings.Contains(respStr, secretKey) {
		t.Fatalf("CRITICAL SECURITY: response contains provisioning key! Response: %s", respStr)
	}
	if !strings.Contains(respStr, "[REDACTED]") {
		t.Errorf("expected [REDACTED] in error response, got %s", respStr)
	}

	// Verify values passed to engine
	if eng.lastURL != "https://cp:8443" || eng.lastKey != secretKey || eng.lastName != "my-laptop" {
		t.Errorf("unexpected engine arguments: url=%s, key=%s, name=%s", eng.lastURL, eng.lastKey, eng.lastName)
	}
}

func TestUnknownFields400(t *testing.T) {
	eng := &fakeEngine{enrolled: false}
	d := setupTestDaemon(t, eng, nil)

	body := `{"controlUrl":"https://cp:8443","provisioningKey":"pk","deviceName":"dev","extraField":"not-allowed"}`
	req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/enroll", strings.NewReader(body)).WithContext(withAdminOpAllowed(context.Background(), true))
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "unknown field") {
		t.Errorf("expected error message to mention unknown field, got: %s", w.Body.String())
	}
}

func TestBodyOver64KiB413(t *testing.T) {
	eng := &fakeEngine{enrolled: false}
	d := setupTestDaemon(t, eng, nil)

	largeData := strings.Repeat("A", 65*1024)
	body := fmt.Sprintf(`{"controlUrl":"https://cp:8443","provisioningKey":"%s","deviceName":"dev"}`, largeData)
	req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/enroll", strings.NewReader(body)).WithContext(withAdminOpAllowed(context.Background(), true))
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large, got %d: %s", w.Code, w.Body.String())
	}
}

func TestEventsReplayOrder(t *testing.T) {
	d := setupTestDaemon(t, nil, nil)

	// Emit 5 events
	for i := 1; i <= 5; i++ {
		d.RecordEvent(fmt.Sprintf("kind-%d", i), fmt.Sprintf(`{"seq":%d}`, i))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req := httptest.NewRequest(http.MethodGet, "http://localhost/v1/events", nil).WithContext(ctx)
	w := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		d.Handler().ServeHTTP(w, req)
		close(done)
	}()

	// Wait briefly for events to be written
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done

	body := w.Body.String()
	lines := strings.Split(strings.TrimSpace(body), "\n")

	var kinds []string
	var payloads []string
	for _, l := range lines {
		if strings.HasPrefix(l, "event: ") {
			kinds = append(kinds, strings.TrimPrefix(l, "event: "))
		} else if strings.HasPrefix(l, "data: ") {
			payloads = append(payloads, strings.TrimPrefix(l, "data: "))
		}
	}

	if len(kinds) != 5 {
		t.Fatalf("expected 5 replayed events, got %d: %s", len(kinds), body)
	}

	for i := 1; i <= 5; i++ {
		wantKind := fmt.Sprintf("kind-%d", i)
		wantPayload := fmt.Sprintf(`{"seq":%d}`, i)
		if kinds[i-1] != wantKind {
			t.Errorf("event %d: got kind %s, want %s", i, kinds[i-1], wantKind)
		}
		if payloads[i-1] != wantPayload {
			t.Errorf("event %d: got payload %s, want %s", i, payloads[i-1], wantPayload)
		}
	}
}

func TestSSEStreamReceivesNewEvent(t *testing.T) {
	d := setupTestDaemon(t, nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pr, pw := io.Pipe()
	req := httptest.NewRequest(http.MethodGet, "http://localhost/v1/events", nil).WithContext(ctx)
	w := &pipeResponseWriter{header: make(http.Header), writer: pw}

	go func() {
		d.Handler().ServeHTTP(w, req)
		_ = pw.Close()
	}()

	reader := bufio.NewReader(pr)

	// Emit an event after the client connects
	time.Sleep(50 * time.Millisecond)
	d.RecordEvent("new-state", `{"state":"connected"}`)

	lineChan := make(chan string, 10)
	go func() {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			lineChan <- strings.TrimSpace(line)
		}
	}()

	var receivedEvent, receivedData bool
	timeout := time.After(2 * time.Second)
	for !receivedEvent || !receivedData {
		select {
		case line := <-lineChan:
			if line == "event: new-state" {
				receivedEvent = true
			}
			if line == `data: {"state":"connected"}` {
				receivedData = true
			}
		case <-timeout:
			t.Fatalf("timed out waiting for event on SSE stream; got event=%v, data=%v", receivedEvent, receivedData)
		}
	}
}

type pipeResponseWriter struct {
	header http.Header
	writer *io.PipeWriter
	status int
}

func (p *pipeResponseWriter) Header() http.Header         { return p.header }
func (p *pipeResponseWriter) Write(b []byte) (int, error) { return p.writer.Write(b) }
func (p *pipeResponseWriter) WriteHeader(status int)      { p.status = status }
func (p *pipeResponseWriter) Flush()                      {}

func TestHostHeaderCheck(t *testing.T) {
	d := setupTestDaemon(t, nil, nil)

	tests := []struct {
		name       string
		host       string
		wantStatus int
	}{
		{"localhost", "localhost", http.StatusOK},
		{"localhost with port", "localhost:8080", http.StatusOK},
		{"empty host", "", http.StatusOK},
		{"evil host", "evil.com", http.StatusForbidden},
		{"evil host with port", "evil.com:8080", http.StatusForbidden},
		{"ip literal", "192.168.1.1", http.StatusForbidden},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://localhost/v1/status", nil)
			req.Host = tc.host
			w := httptest.NewRecorder()
			d.Handler().ServeHTTP(w, req)

			if w.Code != tc.wantStatus {
				t.Errorf("host %q: got status %d, want %d", tc.host, w.Code, tc.wantStatus)
			}
		})
	}
}

func TestEventStreamLimit8(t *testing.T) {
	d := setupTestDaemon(t, nil, nil)
	srv := httptest.NewServer(d.Handler())
	defer srv.Close()
	// The test server's Host is 127.0.0.1:port; the API only accepts "localhost".
	open := func(ctx context.Context) (int, func()) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/events", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "localhost"
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, func() { _ = resp.Body.Close() }
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var cancels []context.CancelFunc
	for i := range 8 {
		cctx, ccancel := context.WithCancel(ctx)
		cancels = append(cancels, ccancel)
		code, closeBody := open(cctx)
		defer closeBody()
		if code != http.StatusOK {
			t.Fatalf("stream %d: got %d, want 200", i+1, code)
		}
	}
	if code, closeBody := open(ctx); code != http.StatusServiceUnavailable && code != http.StatusTooManyRequests {
		closeBody()
		t.Fatalf("9th stream: got %d, want 503 or 429", code)
	} else {
		closeBody()
	}
	cancels[0]()
	deadline := time.Now().Add(2 * time.Second)
	for {
		code, closeBody := open(ctx)
		closeBody()
		if code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stream slot not released after cancellation: %d", code)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestFlows(t *testing.T) {
	eng := &fakeEngine{flowsJSON: `[{"flow":{"domain":"example.org"}}]`}
	d := setupTestDaemon(t, eng, nil)

	req := httptest.NewRequest(http.MethodGet, "http://localhost/v1/flows?limit=10", nil)
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("code %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "example.org") {
		t.Errorf("expected flow record in response, got %s", w.Body.String())
	}
}

func TestSnapshot(t *testing.T) {
	eng := &fakeEngine{}
	h := setupTestDaemon(t, eng, nil).Handler()
	get := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://localhost/v1/snapshot", nil))
		return w
	}
	if w := get(); w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Fatalf("no snapshot: %d %q", w.Code, w.Body)
	}
	eng.snapJSON = `{"version":3}`
	if w := get(); w.Code != http.StatusOK || w.Body.String() != eng.snapJSON {
		t.Fatalf("snapshot: %d %q", w.Code, w.Body)
	}
}

func TestServeWithUnixSocket(t *testing.T) {
	d := setupTestDaemon(t, nil, nil)

	sockPath := fmt.Sprintf("%s/test-%d.sock", t.TempDir(), time.Now().UnixNano())
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- d.Serve(ctx, ln)
	}()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 2 * time.Second,
	}

	resp, err := client.Get("http://localhost/v1/status")
	if err != nil {
		t.Fatalf("get status via unix socket: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("serve error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("serve did not terminate on cancel")
	}
}

func TestDaemonPosture(t *testing.T) {
	eng := &fakeEngine{enrolled: false}
	d := setupTestDaemon(t, eng, nil)

	// Enroll should call SetPosture before Enroll
	body := `{"controlUrl":"https://cp:8443","provisioningKey":"test-pk","deviceName":"test-dev"}`
	req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/enroll", strings.NewReader(body)).WithContext(withAdminOpAllowed(context.Background(), true))
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("enroll failed: %d: %s", w.Code, w.Body.String())
	}
	if eng.postureCalls < 1 {
		t.Fatalf("expected SetPosture call before enroll, got %d", eng.postureCalls)
	}
	if eng.lastPosture == "" {
		t.Fatal("expected non-empty posture payload")
	}

	callsAfterEnroll := eng.postureCalls

	// Connect should call SetPosture before Start
	if err := d.Connect(context.Background()); err != nil {
		t.Fatalf("connect failed: %v", err)
	}
	if eng.postureCalls <= callsAfterEnroll {
		t.Fatalf("expected SetPosture call before Start, got %d calls total", eng.postureCalls)
	}
}

func TestDaemonReauth(t *testing.T) {
	tests := []struct {
		name         string
		host         string
		allowAdmin   bool
		body         string
		reauthURL    string
		reauthErr    error
		wantStatus   int
		wantURL      string
		wantReturnTo string
	}{
		{
			name:         "success for non-admin local user",
			host:         "localhost",
			allowAdmin:   false,
			body:         `{"returnTo":"http://127.0.0.1:53111/callback"}`,
			reauthURL:    "https://cp.example.com/v1/device/reauth/start?id=abc",
			wantStatus:   http.StatusOK,
			wantURL:      "https://cp.example.com/v1/device/reauth/start?id=abc",
			wantReturnTo: "http://127.0.0.1:53111/callback",
		},
		{
			name:       "empty returnTo rejected",
			host:       "localhost",
			body:       `{"returnTo":""}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "unknown field rejected",
			host:       "localhost",
			body:       `{"returnTo":"http://127.0.0.1:53111/cb","extra":1}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "bad host header rejected",
			host:       "evil.example",
			body:       `{"returnTo":"http://127.0.0.1:53111/cb"}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "oversized body rejected",
			host:       "localhost",
			body:       `{"returnTo":"` + strings.Repeat("a", maxRequestBodySize+10) + `"}`,
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			name:       "not enrolled maps to 400",
			host:       "localhost",
			body:       `{"returnTo":"http://127.0.0.1:53111/cb"}`,
			reauthErr:  fmt.Errorf("mobile: not enrolled"),
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "409 conflict propagated",
			host:       "localhost",
			body:       `{"returnTo":"http://127.0.0.1:53111/cb"}`,
			reauthErr:  fmt.Errorf("mobile: start reauth: http 409: no idp"),
			wantStatus: http.StatusConflict,
		},
		{
			name:       "429 rate limit propagated",
			host:       "localhost",
			body:       `{"returnTo":"http://127.0.0.1:53111/cb"}`,
			reauthErr:  fmt.Errorf("mobile: start reauth: http 429: rate limit"),
			wantStatus: http.StatusTooManyRequests,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			eng := &fakeEngine{
				enrolled:  true,
				reauthURL: tc.reauthURL,
				reauthErr: tc.reauthErr,
			}
			d := setupTestDaemon(t, eng, nil)
			req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/reauth", strings.NewReader(tc.body))
			req.Host = tc.host
			req = req.WithContext(withAdminOpAllowed(req.Context(), tc.allowAdmin))
			w := httptest.NewRecorder()
			d.Handler().ServeHTTP(w, req)

			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if tc.wantStatus == http.StatusOK {
				var resp struct {
					URL string `json:"url"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
					t.Fatalf("decode response: %v", err)
				}
				if resp.URL != tc.wantURL {
					t.Fatalf("url = %q, want %q", resp.URL, tc.wantURL)
				}
				if eng.lastReturnTo != tc.wantReturnTo {
					t.Fatalf("engine returnTo = %q, want %q", eng.lastReturnTo, tc.wantReturnTo)
				}
			}
		})
	}
}

func TestDaemonReauthComplete(t *testing.T) {
	tests := []struct {
		name              string
		body              string
		completeReauthErr error
		wantStatus        int
		wantCode          string
	}{
		{
			name:       "success",
			body:       `{"code":"one-time-code"}`,
			wantStatus: http.StatusNoContent,
			wantCode:   "one-time-code",
		},
		{
			name:       "blank code rejected",
			body:       `{"code":"   "}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "unknown field rejected",
			body:       `{"code":"one-time-code","extra":1}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:              "403 forbidden propagated",
			body:              `{"code":"one-time-code"}`,
			completeReauthErr: fmt.Errorf("mobile: complete reauth: http 403: x"),
			wantStatus:        http.StatusForbidden,
		},
		{
			name:              "other error maps to 502",
			body:              `{"code":"one-time-code"}`,
			completeReauthErr: fmt.Errorf("mobile: complete reauth: connection failed"),
			wantStatus:        http.StatusBadGateway,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			eng := &fakeEngine{
				enrolled:          true,
				completeReauthErr: tc.completeReauthErr,
			}
			d := setupTestDaemon(t, eng, nil)
			req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/reauth/complete", strings.NewReader(tc.body))
			req.Host = "localhost"
			w := httptest.NewRecorder()
			d.Handler().ServeHTTP(w, req)

			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if tc.wantStatus == http.StatusNoContent {
				if w.Body.Len() != 0 {
					t.Fatalf("expected empty body on 204, got %q", w.Body.String())
				}
				if eng.lastReauthCode != tc.wantCode {
					t.Fatalf("engine code = %q, want %q", eng.lastReauthCode, tc.wantCode)
				}
			}
		})
	}
}

func TestReapplyNetworkOnSnapshot(t *testing.T) {
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
	eng := &fakeEngine{enrolled: true, localNets: lan}
	netMgr := &fakeNetManager{}
	d := setupTestDaemon(t, eng, netMgr)
	if err := d.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Disconnect() }()
	if !slices.Equal(netMgr.lastCfg.LocalNetworks, lan) {
		t.Fatalf("connect: local networks %v", netMgr.lastCfg.LocalNetworks)
	}

	// Same networks: nothing to do.
	d.reapplyNetwork()
	if netMgr.configCalls != 1 || netMgr.undoCalls != 0 {
		t.Fatalf("unchanged: configure %d, undo %d", netMgr.configCalls, netMgr.undoCalls)
	}

	// The snapshot now enforces a full tunnel: old rules removed, new ones applied.
	eng.mu.Lock()
	eng.localNets = nil
	eng.mu.Unlock()
	d.reapplyNetwork()
	if netMgr.configCalls != 2 || netMgr.undoCalls != 1 || netMgr.lastCfg.LocalNetworks != nil {
		t.Fatalf("changed: configure %d, undo %d, nets %v", netMgr.configCalls, netMgr.undoCalls, netMgr.lastCfg.LocalNetworks)
	}
	if netMgr.lastCfg.Dev == "" || !netMgr.lastCfg.KillSwitch {
		t.Fatalf("re-applied config lost fields: %+v", netMgr.lastCfg)
	}

	if netMgr.holdCalls != 1 || netMgr.holds != 0 {
		t.Fatalf("holds: %d calls, %d left", netMgr.holdCalls, netMgr.holds)
	}

	// The new settings fail once: the old ones come back and the tunnel stays up.
	eng.mu.Lock()
	eng.localNets = lan
	eng.mu.Unlock()
	netMgr.mu.Lock()
	netMgr.failConfigs = 1
	netMgr.mu.Unlock()
	d.reapplyNetwork()
	if !d.IsConnected() || netMgr.configCalls != 4 || netMgr.lastCfg.LocalNetworks != nil || netMgr.holds != 0 {
		t.Fatalf("kept old: connected %v, configure %d, nets %v, holds %d", d.IsConnected(), netMgr.configCalls, netMgr.lastCfg.LocalNetworks, netMgr.holds)
	}

	// Old and new fail: the tunnel stops, and the kill switch stays until the user acts.
	eng.mu.Lock()
	eng.localNets = lan
	eng.mu.Unlock()
	netMgr.mu.Lock()
	netMgr.configErr = errors.New("boom")
	netMgr.mu.Unlock()
	d.reapplyNetwork()
	if d.IsConnected() {
		t.Fatal("tunnel must stop when re-apply fails")
	}
	d.reapplyNetwork() // not connected: no-op
	if netMgr.configCalls != 6 {
		t.Fatalf("configure calls %d", netMgr.configCalls)
	}
	if netMgr.holds != 1 {
		t.Fatalf("traffic is not blocked after the tunnel stopped: %d holds", netMgr.holds)
	}
	if err := d.Disconnect(); err != nil || netMgr.holds != 0 {
		t.Fatalf("disconnect: %v, %d holds left", err, netMgr.holds)
	}
}

func TestTransportEndpoints(t *testing.T) {
	eng := &fakeEngine{enrolled: true}
	d := setupTestDaemon(t, eng, nil)
	do := func(method, body string) (int, string) {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, httptest.NewRequest(method, "http://localhost/v1/transport", r))
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	tests := []struct {
		name     string
		method   string
		body     string
		wantCode int
		wantBody string
	}{
		{"default", http.MethodGet, "", http.StatusOK, `{"mode":"auto"}`},
		{"set tcp", http.MethodPost, `{"mode":"tcp"}`, http.StatusOK, `{"mode":"tcp"}`},
		{"read back", http.MethodGet, "", http.StatusOK, `{"mode":"tcp"}`},
		{"invalid mode", http.MethodPost, `{"mode":"udp"}`, http.StatusBadRequest, ""},
		{"unknown field", http.MethodPost, `{"mode":"auto","x":1}`, http.StatusBadRequest, ""},
		{"unchanged after errors", http.MethodGet, "", http.StatusOK, `{"mode":"tcp"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, body := do(tt.method, tt.body)
			if code != tt.wantCode || (tt.wantBody != "" && body != tt.wantBody) {
				t.Fatalf("%s: %d %s", tt.method, code, body)
			}
		})
	}
}
