//go:build isolationsmoke

package isolation

// What the session's Chromium asks the Edge for when the user opens a file, with downloads
// forbidden by policy. The safe copy of downloads relies on this behaviour, so it is checked
// against every new session image.

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
)

// downloadPage opens one file per key and reports every half second that it is still shown.
const downloadPage = `<!doctype html><body>
<a id="a" href="/attachment.pdf">attachment</a><a id="b" href="/inline.pdf">inline</a>
<a id="c" href="/photo.png" download>image</a><a id="d" href="/inline-new-tab.pdf" target="_blank">new tab</a>
<a id="e" href="/large-attachment.pdf">large</a><a id="g" href="/inline-large.pdf">large inline</a>
<form id="f" method="post" action="/form.pdf"><input type="hidden" name="n" value="1"></form>
<script>
document.addEventListener('keydown',e=>{const x=document.getElementById(e.key);if(!x)return;
 if(x.tagName==='FORM')x.submit();else x.click();});
setInterval(()=>fetch('/alive'),500);
</script>`

type seenRequest struct {
	Method, Path, Range, Dest, Mode string
	Written                         int
	Done                            bool // the whole answer was written
}

type countingWriter struct {
	http.ResponseWriter
	n   int
	err error
}

func (w *countingWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.n += n
	if err != nil {
		w.err = err
	}
	return n, err
}

// oneConn is a listener that yields one connection and then blocks until it is closed.
type oneConn struct {
	c    chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *oneConn) Accept() (net.Conn, error) {
	select {
	case c := <-l.c:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *oneConn) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *oneConn) Addr() net.Addr { return &net.TCPAddr{} }

// serveStream serves h over TLS on one proxy stream until the browser closes it.
func serveStream(c net.Conn, cfg *tls.Config, h http.Handler) {
	l := &oneConn{c: make(chan net.Conn, 1), done: make(chan struct{})}
	l.c <- tls.Server(c, cfg)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: time.Minute, ConnState: func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed || s == http.StateHijacked {
			_ = l.Close()
		}
	}}
	_ = srv.Serve(l)
}

func TestSessionDownloadRequests(t *testing.T) {
	image := os.Getenv("OPENSASE_SESSION_IMAGE")
	if image == "" {
		image = "opensase/isolation-session:dev"
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed")
	}
	pdf := smokePDF()
	large := append(bytes.Clone(pdf), bytes.Repeat([]byte("%padding\n"), 1<<20)...)
	var mu sync.Mutex
	var seen []*seenRequest
	alive := 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/alive" {
			mu.Lock()
			alive++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(downloadPage))
			return
		case "/favicon.ico":
			w.WriteHeader(http.StatusNotFound)
			return
		}
		s := &seenRequest{Method: r.Method, Path: r.URL.Path, Range: r.Header.Get("Range"),
			Dest: r.Header.Get("Sec-Fetch-Dest"), Mode: r.Header.Get("Sec-Fetch-Mode")}
		mu.Lock()
		seen = append(seen, s)
		mu.Unlock()
		cw := &countingWriter{ResponseWriter: w}
		if r.URL.Path == "/photo.png" {
			w.Header().Set("Content-Type", "image/png")
			_, _ = cw.Write([]byte("\x89PNG\r\n\x1a\n"))
		} else {
			body := pdf
			w.Header().Set("Content-Type", "application/pdf")
			if !strings.HasPrefix(r.URL.Path, "/inline") {
				w.Header().Set("Content-Disposition", `attachment; filename="x.pdf"`)
			}
			if strings.Contains(r.URL.Path, "large") {
				body = large
			}
			http.ServeContent(cw, r, "", time.Unix(1700000000, 0), bytes.NewReader(body))
		}
		mu.Lock()
		s.Written, s.Done = cw.n, cw.err == nil
		mu.Unlock()
	})

	for _, tc := range []struct {
		key, path string
		stays     bool // the page that held the link is still shown
	}{
		{"a", "/attachment.pdf", true},
		{"b", "/inline.pdf", false},
		{"c", "/photo.png", true},
		{"d", "/inline-new-tab.pdf", true},
		{"e", "/large-attachment.pdf", true},
		{"f", "/form.pdf", true},
		{"g", "/inline-large.pdf", false},
	} {
		t.Run(tc.path[1:], func(t *testing.T) {
			mu.Lock()
			seen, alive = nil, 0
			mu.Unlock()
			dc := startDownloadSession(t, image, h)
			waitFor(t, "the page", func() bool { mu.Lock(); defer mu.Unlock(); return alive > 1 })
			_ = dc.SendText(fmt.Sprintf(`{"t":"key","d":true,"k":%q}`, tc.key))
			_ = dc.SendText(fmt.Sprintf(`{"t":"key","d":false,"k":%q}`, tc.key))
			waitFor(t, "the file request", func() bool { mu.Lock(); defer mu.Unlock(); return len(seen) > 0 })
			time.Sleep(3 * time.Second) // more ranges, retries
			mu.Lock()
			alive = 0
			mu.Unlock()
			time.Sleep(3 * time.Second)
			mu.Lock()
			defer mu.Unlock()
			for _, s := range seen {
				t.Logf("%+v", *s)
			}
			t.Logf("page still running: %v", alive > 0)
			if seen[0].Path != tc.path {
				t.Errorf("first request %s, want %s", seen[0].Path, tc.path)
			}
			if tc.stays && alive == 0 {
				t.Error("the page with the link is gone")
			}
		})
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timeout waiting for %s", what)
}

// startDownloadSession runs one session container on https://origin.test/ served by h and
// returns the viewer's input channel once it is open.
func startDownloadSession(t *testing.T, image string, h http.Handler) *webrtc.DataChannel {
	t.Helper()
	seccomp, _ := filepath.Abs("../../deploy/isolation/seccomp-chromium.json")
	dir, err := os.MkdirTemp("", "isosmoke")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	id := fmt.Sprintf("%032x", time.Now().UnixNano())
	sock, err := listenSession(context.Background(), filepath.Join(dir, id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sock.close() })
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	viewer, err := webrtc.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = viewer.Close() })
	_, _ = viewer.AddTransceiverFromKind(webrtc.RTPCodecTypeVideo, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionRecvonly})
	dc, _ := viewer.CreateDataChannel("input", nil)
	open := make(chan struct{})
	dc.OnOpen(func() { close(open) })
	offer, _ := viewer.CreateOffer(nil)
	gathered := webrtc.GatheringCompletePromise(viewer)
	_ = viewer.SetLocalDescription(offer)
	<-gathered

	rootPEM, originTLS := smokeInspectionCA(t, "origin.test")
	if err := installTrustRoot(string(rootPEM), "", "acme", sock.dir); err != nil {
		t.Fatal(err)
	}
	ag := &smokeAgent{t: t, answer: make(chan string, 1), relay: relay, events: make(chan event, 256), targets: make(chan string, 1024),
		served: make(chan string, 16), tls: originTLS, handler: h,
		sig: signalRequest{URL: "https://origin.test/", Offer: viewer.LocalDescription().SDP, Candidate: relay.LocalAddr().String(), Width: 1280, Height: 720}}
	go sock.serve(context.Background(), ag)
	rt, _ := NewCLIRuntime("docker")
	if _, err := rt.Start(context.Background(), SessionSpec{ID: id, SocketDir: sock.dir, Image: image, Seccomp: seccomp, Width: 1280, Height: 720}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Stop(context.Background(), id) })
	select {
	case answer := <-ag.answer:
		if err := viewer.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer}); err != nil {
			t.Fatal(err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("no answer from the session")
	}
	select {
	case <-open:
	case <-time.After(30 * time.Second):
		t.Fatal("the input channel did not open")
	}
	return dc
}

// smokePDF is a one-page PDF with a correct cross-reference table.
func smokePDF() []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	var off []int
	for i, o := range []string{
		"<</Type/Catalog/Pages 2 0 R>>",
		"<</Type/Pages/Kids[3 0 R]/Count 1>>",
		"<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 300]/Contents 4 0 R/Resources<</Font<</F<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>>>>>>>",
		"<</Length 38>>stream\nBT /F 24 Tf 40 150 Td (OpenSASE) Tj ET \nendstream",
	} {
		off = append(off, b.Len())
		fmt.Fprintf(&b, "%d 0 obj%s\nendobj\n", i+1, o)
	}
	x := b.Len()
	b.WriteString("xref\n0 5\n0000000000 65535 f \n")
	for _, o := range off {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer<</Size 5/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n", x)
	return b.Bytes()
}
