package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/isolation"

	"github.com/coder/websocket"
)

type fakeBrowser struct {
	frames chan Frame
	done   chan struct{}
	once   sync.Once
	mu     sync.Mutex
	inputs []Input
}

func newFakeBrowser() *fakeBrowser {
	return &fakeBrowser{frames: make(chan Frame, 4), done: make(chan struct{})}
}

func (b *fakeBrowser) Frames() <-chan Frame     { return b.frames }
func (b *fakeBrowser) Done() <-chan struct{}    { return b.done }
func (b *fakeBrowser) Locations() <-chan string { return nil }
func (b *fakeBrowser) Close() error             { b.once.Do(func() { close(b.done) }); return nil }
func (b *fakeBrowser) Input(_ context.Context, in Input) error {
	b.mu.Lock()
	b.inputs = append(b.inputs, in)
	b.mu.Unlock()
	return nil
}
func (b *fakeBrowser) got() []Input {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Input(nil), b.inputs...)
}

type fakeLauncher struct {
	mu       sync.Mutex
	browsers []*fakeBrowser
	urls     []string
	fail     error
}

func (l *fakeLauncher) Launch(_ context.Context, o LaunchOptions) (Browser, error) {
	target := o.URL
	if l.fail != nil {
		return nil, l.fail
	}
	b := newFakeBrowser()
	l.mu.Lock()
	l.browsers = append(l.browsers, b)
	l.urls = append(l.urls, target)
	l.mu.Unlock()
	return b, nil
}

type fixture struct {
	priv ed25519.PrivateKey
	l    *fakeLauncher
	m    *Manager
	srv  *httptest.Server
	now  time.Time
	mu   sync.Mutex
}

func newFixture(t *testing.T, maxSessions int) *fixture {
	t.Helper()
	pub, priv := testKey(t)
	v, err := isolation.NewVerifier([]ed25519.PublicKey{pub}, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{priv: priv, l: &fakeLauncher{}, now: time.Now()}
	f.m, err = NewManager(ManagerConfig{Launcher: f.l, Verifier: v, MaxSessions: maxSessions, Now: f.clock})
	if err != nil {
		t.Fatal(err)
	}
	f.srv = httptest.NewTLSServer(NewServer(f.m, nil))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fixture) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fixture) advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

func (f *fixture) ticket(t *testing.T, target string) string {
	t.Helper()
	enc, err := isolation.IssueTicket(f.priv, "tenant-a", "device-1", target, f.clock(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

func (f *fixture) client(t *testing.T) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := *f.srv.Client()
	c.Jar = jar
	return &c
}

// open follows a ticket link and returns the viewer URL it lands on.
func (f *fixture) open(t *testing.T, c *http.Client, target string) string {
	t.Helper()
	resp, err := c.Get(isolation.OpenURL(f.srv.URL, f.ticket(t, target)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Request.URL.Path, "/s/") {
		t.Fatalf("open: %d at %s", resp.StatusCode, resp.Request.URL)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("viewer CSP = %q", csp)
	}
	return resp.Request.URL.String()
}

func TestOpenAndView(t *testing.T) {
	f := newFixture(t, 4)
	c := f.client(t)
	viewer := f.open(t, c, "https://example.com/page")
	if got := f.l.urls; len(got) != 1 || got[0] != "https://example.com/page" {
		t.Fatalf("launched %v", got)
	}
	// Another browser without the cookie gets nothing.
	resp, err := f.client(t).Get(viewer)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("viewer without cookie: %d", resp.StatusCode)
	}
}

func TestTicketSingleUseOverHTTP(t *testing.T) {
	f := newFixture(t, 4)
	link := isolation.OpenURL(f.srv.URL, f.ticket(t, "https://example.com/"))
	c := f.client(t)
	r1, err := c.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	r2, err := f.client(t).Get(link)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r1.StatusCode != http.StatusOK || r2.StatusCode != http.StatusForbidden {
		t.Fatalf("first %d, replay %d", r1.StatusCode, r2.StatusCode)
	}
}

func TestSessionLimit(t *testing.T) {
	f := newFixture(t, 1)
	f.open(t, f.client(t), "https://example.com/")
	resp, err := f.client(t).Get(isolation.OpenURL(f.srv.URL, f.ticket(t, "https://example.com/")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("over the limit: %d", resp.StatusCode)
	}
}

func dialViewer(t *testing.T, f *fixture, c *http.Client, viewer, origin string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	wsURL := "wss" + strings.TrimPrefix(viewer, "https") + "ws"
	h := http.Header{}
	h.Set("Origin", origin)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPClient: c, HTTPHeader: h})
}

func TestViewerStreamsAndForwardsInput(t *testing.T) {
	f := newFixture(t, 4)
	c := f.client(t)
	viewer := f.open(t, c, "https://example.com/")
	conn, _, err := dialViewer(t, f, c, viewer, f.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	b := f.l.browsers[0]
	b.frames <- Frame{JPEG: []byte("jpeg-1")}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	typ, data, err := conn.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || string(data) != "jpeg-1" {
		t.Fatalf("frame: %v %q %v", typ, data, err)
	}
	for _, m := range []string{
		`{"t":"mouse","e":"down","x":10,"y":10,"b":"left","c":1}`,
		`{"t":"paste","text":"secret"}`, // refused, not forwarded
		`{"t":"go","url":"file:///etc/passwd"}`,
		`{"t":"key","e":"down","key":"a","text":"a"}`,
	} {
		if err := conn.Write(ctx, websocket.MessageText, []byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(b.got()) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	got := b.got()
	if len(got) != 2 || got[0].Kind != "mouse" || got[1].Kind != "key" {
		t.Fatalf("forwarded %+v", got)
	}
	// A second viewer of the same session is refused.
	if _, resp, err := dialViewer(t, f, c, viewer, f.srv.URL); err == nil || resp == nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("second viewer: %v", err)
	}
	// Close ends the session and its browser.
	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"t":"close"}`)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-b.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("browser not closed")
	}
	if f.m.Count() != 0 {
		t.Fatalf("sessions left: %d", f.m.Count())
	}
}

func TestViewerRefusesCrossOrigin(t *testing.T) {
	f := newFixture(t, 4)
	c := f.client(t)
	viewer := f.open(t, c, "https://example.com/")
	if _, _, err := dialViewer(t, f, c, viewer, "https://evil.example"); err == nil {
		t.Fatal("cross-origin WebSocket accepted")
	}
}

func TestReapIdleAndOld(t *testing.T) {
	f := newFixture(t, 4)
	f.open(t, f.client(t), "https://example.com/")
	f.advance(DefaultIdleTimeout - time.Second)
	f.m.Reap()
	if f.m.Count() != 1 {
		t.Fatal("reaped too early")
	}
	f.advance(2 * time.Second)
	f.m.Reap()
	if f.m.Count() != 0 {
		t.Fatal("idle session not reaped")
	}
	select {
	case <-f.l.browsers[0].Done():
	default:
		t.Fatal("browser of reaped session still running")
	}
}

func TestLaunchFailure(t *testing.T) {
	f := newFixture(t, 4)
	f.l.fail = errors.New("no chromium")
	resp, err := f.client(t).Get(isolation.OpenURL(f.srv.URL, f.ticket(t, "https://example.com/")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || f.m.Count() != 0 {
		t.Fatalf("launch failure: %d, %d sessions", resp.StatusCode, f.m.Count())
	}
}

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}
