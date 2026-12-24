package isolation

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/yuky2020/opensase/pkg/api"
)

// fakeRuntime records container starts and stops.
type fakeRuntime struct {
	mu       sync.Mutex
	started  []SessionSpec
	stopped  []string
	running  map[string]bool
	startErr error
}

func newFakeRuntime(leftover ...string) *fakeRuntime {
	r := &fakeRuntime{running: map[string]bool{}}
	for _, id := range leftover {
		r.running[id] = true
	}
	return r
}

func (r *fakeRuntime) Start(_ context.Context, s SessionSpec) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.startErr != nil {
		return "", r.startErr
	}
	r.started = append(r.started, s)
	r.running[s.ID] = true
	return "c-" + s.ID, nil
}

func (r *fakeRuntime) Stop(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = append(r.stopped, id)
	delete(r.running, id)
	return nil
}

func (r *fakeRuntime) List(context.Context) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var ids []string
	for id := range r.running {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids, nil
}

func (r *fakeRuntime) crash(id string) {
	r.mu.Lock()
	delete(r.running, id)
	r.mu.Unlock()
}

func (r *fakeRuntime) wasStopped(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.stopped, id)
}

func (r *fakeRuntime) spec(id string) (SessionSpec, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.started {
		if s.ID == id {
			return s, true
		}
	}
	return SessionSpec{}, false
}

// A CONNECT to bigTarget answers bigSize bytes and ends without reading the request.
const (
	bigTarget = "big.example:443"
	bigSize   = 1 << 20
)

// fakeEdge serves node links over pipes and records what the node sends.
type fakeEdge struct {
	t        *testing.T
	cmds     chan api.IsolationCommand
	mu       sync.Mutex
	hellos   []api.IsolationHello
	capacity []api.IsolationHello
	answers  map[string]string
	ended    map[string]string
	connects []string // "<session> <target>"
	conns    []net.Conn
	convert  http.HandlerFunc // serves conversions when set
}

func newFakeEdge(t *testing.T) *fakeEdge {
	return &fakeEdge{t: t, cmds: make(chan api.IsolationCommand, 16), answers: map[string]string{}, ended: map[string]string{}}
}

func (e *fakeEdge) dial(ctx context.Context, _ api.IsolationEdge) (net.Conn, error) {
	srv, cli := net.Pipe()
	e.mu.Lock()
	e.conns = append(e.conns, srv)
	e.mu.Unlock()
	go (&http2.Server{}).ServeConn(srv, &http2.ServeConnOpts{Context: ctx, Handler: http.HandlerFunc(e.serve)}) //nolint:staticcheck // SA1019: test pipe
	return cli, nil
}

// drop closes every link, as if the Edge went away.
func (e *fakeEdge) drop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range e.conns {
		_ = c.Close()
	}
	e.conns = nil
}

func (e *fakeEdge) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		e.mu.Lock()
		e.connects = append(e.connects, r.Header.Get(api.IsolationSessionHeader)+" "+r.Host)
		e.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		if r.Host == bigTarget { // the site sends its answer and closes at once
			_, _ = w.Write(make([]byte, bigSize))
			return
		}
		rc := http.NewResponseController(w)
		_ = rc.Flush()
		buf := make([]byte, 64)
		n, _ := r.Body.Read(buf)
		_, _ = fmt.Fprintf(w, "edge:%s", buf[:n])
		_ = rc.Flush()
		return
	}
	switch {
	case e.convert != nil && strings.HasPrefix(r.URL.Path, "/v1/isolation/conversions/"):
		e.convert(w, r)
	case r.URL.Path == "/v1/isolation/attach":
		var h api.IsolationHello
		_ = json.NewDecoder(r.Body).Decode(&h)
		e.mu.Lock()
		e.hellos = append(e.hellos, h)
		e.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_ = rc.Flush()
		enc := json.NewEncoder(w)
		for {
			select {
			case c := <-e.cmds:
				_ = enc.Encode(c)
				_ = rc.Flush()
			case <-r.Context().Done():
				return
			}
		}
	case r.URL.Path == "/v1/isolation/capacity":
		var h api.IsolationHello
		_ = json.NewDecoder(r.Body).Decode(&h)
		e.mu.Lock()
		e.capacity = append(e.capacity, h)
		e.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case strings.HasSuffix(r.URL.Path, "/answer"):
		var a api.IsolationAnswer
		_ = json.NewDecoder(r.Body).Decode(&a)
		e.mu.Lock()
		e.answers[sessionOf(r.URL.Path)] = a.SDP
		e.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case strings.HasSuffix(r.URL.Path, "/ended"):
		var x api.IsolationEnded
		_ = json.NewDecoder(r.Body).Decode(&x)
		e.mu.Lock()
		e.ended[sessionOf(r.URL.Path)] = x.Reason
		e.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func sessionOf(p string) string {
	parts := strings.Split(p, "/")
	return parts[len(parts)-2]
}

func (e *fakeEdge) endedReason(id string) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.ended[id]
	return r, ok
}

func (e *fakeEdge) lastFree() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.capacity) == 0 {
		return -1
	}
	return e.capacity[len(e.capacity)-1].Free
}

func waitUntil(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type agentFixture struct {
	t    *testing.T
	a    *agent
	rt   *fakeRuntime
	edge *fakeEdge
	now  time.Time
	nmu  sync.Mutex
}

func newAgentFixture(t *testing.T, slots int, leftover ...string) *agentFixture {
	t.Helper()
	f := &agentFixture{t: t, rt: newFakeRuntime(leftover...), edge: newFakeEdge(t), now: time.Unix(1_800_000_000, 0)}
	dir, err := os.MkdirTemp("", "iso") // short: Unix socket paths are limited to about 108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	a := newAgent(slog.New(slog.DiscardHandler), f.rt, slots, dir)
	a.image, a.version = "img:1", "test"
	a.memFree = func() (uint64, bool) { return 8 << 30, true }
	a.dial = f.edge.dial
	a.now = func() time.Time { f.nmu.Lock(); defer f.nmu.Unlock(); return f.now }
	f.a = a
	ctx, cancel := context.WithCancel(context.Background())
	if err := a.prepare(ctx); err != nil {
		t.Fatal(err)
	}
	a.setEdges(ctx, []api.IsolationEdge{{EdgeID: "edge-1", Addr: "edge-1:8443"}})
	t.Cleanup(func() { cancel(); a.closeAll(context.Background()) })
	waitUntil(t, "attach", func() bool { f.edge.mu.Lock(); defer f.edge.mu.Unlock(); return len(f.edge.hellos) == 1 })
	return f
}

func (f *agentFixture) advance(d time.Duration) {
	f.nmu.Lock()
	f.now = f.now.Add(d)
	f.nmu.Unlock()
}

func sid(n int) string { return fmt.Sprintf("%032x", n) }

// start sends a start command and waits for the container.
func (f *agentFixture) start(id string) SessionSpec {
	f.t.Helper()
	f.edge.cmds <- api.IsolationCommand{Op: "start", SessionID: id, Tenant: "acme", DeviceID: "d1", URL: "https://example.com/",
		Offer: "v=0 offer", Candidate: "100.64.0.1:40000", Width: 1280, Height: 720}
	var s SessionSpec
	waitUntil(f.t, "container start", func() bool { var ok bool; s, ok = f.rt.spec(id); return ok })
	return s
}

// helper opens a stream on the session socket like the session helper does.
func helper(t *testing.T, spec SessionSpec, header string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", filepath.Join(spec.SocketDir, socketName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, header+"\n"); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAgentSession(t *testing.T) {
	f := newAgentFixture(t, 2)
	if h := f.edge.hellos[0]; h.Slots != 2 || h.Free != 2 || h.Version != "test" {
		t.Fatalf("hello %+v", h)
	}
	id := sid(1)
	spec := f.start(id)
	if spec.Image != "img:1" || spec.Width != 1280 || spec.Height != 720 || filepath.Base(spec.SocketDir) != id {
		t.Fatalf("spec %+v", spec)
	}
	waitUntil(t, "capacity 1", func() bool { return f.edge.lastFree() == 1 })

	// Signal: the helper gets the offer and the one candidate; its answer reaches the Edge.
	c := helper(t, spec, `{"kind":"signal"}`)
	var req signalRequest
	if err := readLine(bufio.NewReader(c), maxSignalLine, &req); err != nil {
		t.Fatal(err)
	}
	if req.URL != "https://example.com/" || req.Offer != "v=0 offer" || req.Candidate != "100.64.0.1:40000" || req.Width != 1280 {
		t.Fatalf("signal %+v", req)
	}
	_, _ = io.WriteString(c, `{"answer":"v=0 answer"}`+"\n")
	waitUntil(t, "answer", func() bool { f.edge.mu.Lock(); defer f.edge.mu.Unlock(); return f.edge.answers[id] == "v=0 answer" })

	// Proxy: a CONNECT with the session header.
	p := helper(t, spec, `{"kind":"proxy","target":"example.com:443"}`)
	_, _ = io.WriteString(p, "hello")
	b := make([]byte, len("edge:hello"))
	if _, err := io.ReadFull(p, b); err != nil || string(b) != "edge:hello" {
		t.Fatalf("proxy %q %v", b, err)
	}
	f.edge.mu.Lock()
	got := slices.Clone(f.edge.connects)
	f.edge.mu.Unlock()
	if !slices.Equal(got, []string{id + " example.com:443"}) {
		t.Fatalf("connects %v", got)
	}

	// The Edge stops it: container and socket directory go, the slot is free again.
	f.edge.cmds <- api.IsolationCommand{Op: "stop", SessionID: id, Reason: "viewer-closed"}
	waitUntil(t, "stop", func() bool { return f.rt.wasStopped(id) })
	waitUntil(t, "ended", func() bool { r, ok := f.edge.endedReason(id); return ok && r == "stopped" })
	waitUntil(t, "socket dir removed", func() bool { _, err := os.Stat(spec.SocketDir); return os.IsNotExist(err) })
	waitUntil(t, "capacity 2", func() bool { return f.edge.lastFree() == 2 })
}

// The end of an answer reaches a slow helper even when the site has already closed.
func TestAgentProxyDeliversTail(t *testing.T) {
	f := newAgentFixture(t, 1)
	spec := f.start(sid(1))
	p := helper(t, spec, `{"kind":"proxy","target":"`+bigTarget+`"}`)
	time.Sleep(100 * time.Millisecond) // let the Edge end the stream while the socket buffer is full
	n, err := io.Copy(io.Discard, p)
	if err != nil || n != bigSize {
		t.Fatalf("got %d of %d bytes: %v", n, bigSize, err)
	}
}

func TestAgentNoFreeSlot(t *testing.T) {
	f := newAgentFixture(t, 1)
	f.start(sid(1))
	f.edge.cmds <- api.IsolationCommand{Op: "start", SessionID: sid(2), Offer: "o", Width: 800, Height: 600}
	waitUntil(t, "refused", func() bool { r, ok := f.edge.endedReason(sid(2)); return ok && r == "error" })
	if _, ok := f.rt.spec(sid(2)); ok {
		t.Fatal("a container was started without a free slot")
	}
	if free := f.edge.lastFree(); free != 0 {
		t.Fatalf("free %d", free)
	}
}

func TestAgentLowMemory(t *testing.T) {
	f := newAgentFixture(t, 2)
	f.a.memFree = func() (uint64, bool) { return 512 << 20, true }
	f.edge.cmds <- api.IsolationCommand{Op: "start", SessionID: sid(1), Offer: "o", Width: 800, Height: 600}
	waitUntil(t, "refused", func() bool { r, ok := f.edge.endedReason(sid(1)); return ok && r == "error" })
	if _, ok := f.rt.spec(sid(1)); ok {
		t.Fatal("a container was started with less than 1 GB available")
	}
}

func TestParseMemAvailable(t *testing.T) {
	tests := []struct {
		in   string
		want uint64
		ok   bool
	}{
		{"MemTotal:       16000000 kB\nMemFree:  100 kB\nMemAvailable:    2048 kB\n", 2048 << 10, true},
		{"MemTotal: 1 kB\n", 0, false},
		{"MemAvailable: x kB\n", 0, false},
		{"MemAvailable: 99999999999999999 kB\n", 0, false},
		{"MemAvailable: 5 MB\n", 0, false},
		{"", 0, false},
	}
	for _, tc := range tests {
		got, ok := parseMemAvailable([]byte(tc.in))
		if got != tc.want || ok != tc.ok {
			t.Errorf("%q: %d %v, want %d %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestAgentTeardown(t *testing.T) {
	cases := []struct {
		name   string
		reason string
		act    func(f *agentFixture, spec SessionSpec)
	}{
		{"idle", "idle", func(f *agentFixture, _ SessionSpec) {
			f.advance(DefaultIdleTimeout)
			f.a.check(context.Background(), false)
		}},
		{"input keeps it", "max-duration", func(f *agentFixture, spec SessionSpec) {
			ev := helper(f.t, spec, `{"kind":"event"}`)
			for range 13 { // 13 x 4m40s > 60 min, never 5 min without input
				f.advance(4*time.Minute + 40*time.Second)
				_, _ = io.WriteString(ev, `{"input":true}`+"\n")
				time.Sleep(20 * time.Millisecond)
				f.a.check(context.Background(), false)
			}
		}},
		{"container exits", "error", func(f *agentFixture, spec SessionSpec) {
			f.rt.crash(spec.ID)
			f.a.check(context.Background(), true)
		}},
		{"helper reports", "viewer-closed", func(f *agentFixture, spec SessionSpec) {
			ev := helper(f.t, spec, `{"kind":"event"}`)
			_, _ = io.WriteString(ev, `{"ended":"viewer-closed"}`+"\n")
		}},
		{"helper reports unknown", "error", func(f *agentFixture, spec SessionSpec) {
			ev := helper(f.t, spec, `{"kind":"event"}`)
			_, _ = io.WriteString(ev, `{"ended":"rm -rf"}`+"\n")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAgentFixture(t, 2)
			id := sid(7)
			spec := f.start(id)
			waitUntil(t, "running", func() bool {
				f.a.mu.Lock()
				defer f.a.mu.Unlock()
				s := f.a.sessions[id]
				return s != nil && s.running.Load()
			})
			tc.act(f, spec)
			waitUntil(t, "ended", func() bool {
				r, ok := f.edge.endedReason(id)
				if ok && r != tc.reason {
					t.Fatalf("reason %q", r)
				}
				return ok && r == tc.reason
			})
			if !f.rt.wasStopped(id) {
				t.Fatal("container not stopped")
			}
			waitUntil(t, "socket dir removed", func() bool { _, err := os.Stat(spec.SocketDir); return os.IsNotExist(err) })
		})
	}
}

func TestAgentLeftoversAndLinkLoss(t *testing.T) {
	f := newAgentFixture(t, 2, sid(99))
	if !f.rt.wasStopped(sid(99)) {
		t.Fatal("leftover container not stopped at start-up")
	}
	spec := f.start(sid(3))
	f.edge.drop()
	waitUntil(t, "session stopped on link loss", func() bool { return f.rt.wasStopped(sid(3)) })
	waitUntil(t, "socket dir removed", func() bool { _, err := os.Stat(spec.SocketDir); return os.IsNotExist(err) })
	// The link comes back and attaches again.
	waitUntil(t, "re-attach", func() bool { f.edge.mu.Lock(); defer f.edge.mu.Unlock(); return len(f.edge.hellos) >= 2 })
}

func TestAgentSetEdges(t *testing.T) {
	f := newAgentFixture(t, 2)
	ctx := context.Background()
	f.a.setEdges(ctx, []api.IsolationEdge{{EdgeID: "edge-1", Addr: "edge-1:8443"}, {EdgeID: "edge-2", Addr: "edge-2:8443"}, {EdgeID: "bad id!", Addr: "x:1"}, {EdgeID: "edge-3", Addr: "no-port"}})
	f.a.mu.Lock()
	n := len(f.a.links)
	f.a.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d links, want 2", n)
	}
	f.a.setEdges(ctx, []api.IsolationEdge{{EdgeID: "edge-2", Addr: "edge-2:8443"}})
	f.a.mu.Lock()
	_, kept := f.a.links["edge-2|edge-2:8443"]
	n = len(f.a.links)
	f.a.mu.Unlock()
	if n != 1 || !kept {
		t.Fatalf("links after removal: %d kept=%v", n, kept)
	}
}

func TestExitHint(t *testing.T) {
	cases := []struct {
		runtime string
		want    string
	}{
		{"runsc", "--host-uds=open"},
		{"", "isolation-smoke"},
		{"runc", "isolation-smoke"},
	}
	for _, tc := range cases {
		if got := exitHint(tc.runtime); !strings.Contains(got, tc.want) {
			t.Errorf("exitHint(%q) = %q, want it to mention %q", tc.runtime, got, tc.want)
		}
	}
}
