package edge

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/isolation/safecopy"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

const pdfFile = "%PDF-1.7\noriginal bytes"

func safeCopyWeb() policy.WebPolicy {
	web := webWith(policy.ActionIsolate)
	web.Isolation.Downloads = policy.IsolationDownloadsSafeCopy
	return web
}

// copyFixture is an egress fixture whose site serves files and whose node has the converter.
type copyFixture struct {
	*egressFixture
	viewer *http.Transport
}

func newCopyFixture(t *testing.T, web policy.WebPolicy, site http.HandlerFunc) *copyFixture {
	t.Helper()
	z := newEgressFixture(t, web)
	z.upstream.Config.Handler = site
	h := z.e.iso
	h.mu.Lock()
	h.sessions["s1"].host = "example.com"
	h.nodes["n1"].hello.Convert = true
	h.mu.Unlock()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12},
		DialContext:     func(context.Context, string, string) (net.Conn, error) { return z.dial(), nil },
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &copyFixture{egressFixture: z, viewer: tr}
}

// open has the remote browser navigate to path and returns the answer it gets.
func (z *copyFixture) open(path string, hdr ...string) (int, string) {
	z.t.Helper()
	code, c := z.connect("s1", "example.com:443")
	if code != http.StatusOK {
		z.t.Fatalf("CONNECT %d", code)
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12})
	if len(hdr) == 0 {
		hdr = []string{"Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document"}
	}
	if _, err := fmt.Fprintf(tc, "GET %s HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip\r\n%s\r\n\r\n", path, strings.Join(hdr, "\r\n")); err != nil {
		z.t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		z.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		z.t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// ask sends one request of the viewer's.
func (z *copyFixture) ask(op string, body map[string]any) (*http.Response, []byte) {
	z.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, "https://example.com/.opensase/isolate/"+op, bytes.NewReader(b))
	resp, err := z.viewer.RoundTrip(req)
	if err != nil {
		z.t.Fatalf("%s: %v", op, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		z.t.Fatal(err)
	}
	return resp, out
}

func (z *copyFixture) files(seen uint64) (uint64, []fileView) {
	z.t.Helper()
	resp, b := z.ask("files", map[string]any{"session": "s1", "seen": seen})
	if resp.StatusCode != http.StatusOK {
		z.t.Fatalf("files: %d", resp.StatusCode)
	}
	var out struct {
		Version uint64
		Files   []fileView
	}
	if err := json.Unmarshal(b, &out); err != nil {
		z.t.Fatal(err)
	}
	return out.Version, out.Files
}

// result waits until the only file of the session has left the state converting.
func (z *copyFixture) result() fileView {
	z.t.Helper()
	var seen uint64
	for range 10 {
		v, files := z.files(seen)
		if len(files) == 1 && files[0].State != copyConverting && files[0].State != copyOffered {
			return files[0]
		}
		seen = v
	}
	z.t.Fatal("no result")
	return fileView{}
}

func (z *copyFixture) memory() int {
	z.e.copies.mu.Lock()
	defer z.e.copies.mu.Unlock()
	return z.e.copies.used
}

// serve answers the next conversion command like a node: it reads the file and sends stream.
func (n *fakeNode) serve(id string, stream []byte) (int, []byte, error) {
	pr, pw := io.Pipe()
	req, _ := http.NewRequest(http.MethodPost, "https://edge/v1/isolation/conversions/"+id, pr)
	resp, err := n.cc.RoundTrip(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = pw.Close()
		return resp.StatusCode, nil, nil
	}
	file := make([]byte, resp.ContentLength)
	if _, err := io.ReadFull(resp.Body, file); err != nil {
		return 0, nil, err
	}
	_, _ = pw.Write(stream)
	_ = pw.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, file, nil
}

func deflated(b []byte) []byte {
	var z bytes.Buffer
	w, _ := flate.NewWriter(&z, flate.BestSpeed)
	_, _ = w.Write(b)
	_ = w.Close()
	return z.Bytes()
}

func pagesStream(st safecopy.Status, pages int) []byte {
	var b bytes.Buffer
	w := safecopy.NewWriter(&b)
	for range pages {
		_ = w.Page(20, 10, bytes.NewReader(make([]byte, 20*10*3)))
	}
	_ = w.Close(st)
	return deflated(b.Bytes())
}

func attachment(name, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", name)
		_, _ = io.WriteString(w, body)
	}
}

// TestSafeCopy is the whole way of a file: offered, converted by the node, fetched once.
func TestSafeCopy(t *testing.T) {
	z := newCopyFixture(t, safeCopyWeb(), attachment(`attachment; filename="../in\"voice.pdf"`, pdfFile))
	if code, body := z.open("/x"); code != 200 || body != pdfFile {
		t.Fatalf("remote browser got %d %q", code, body)
	}
	v, files := z.files(0)
	if len(files) != 1 || files[0].State != copyOffered || files[0].Name != "invoice.pdf" || files[0].Host != "example.com" ||
		files[0].Size != int64(len(pdfFile)) || files[0].Ticket != "" {
		t.Fatalf("offer %+v", files)
	}
	id := files[0].ID
	select {
	case c := <-z.node.cmds:
		t.Fatalf("command %+v without a click", c)
	default:
	}

	// The next poll waits for the change that the click makes.
	changed := make(chan []fileView, 1)
	go func() { _, f := z.files(v); changed <- f }()
	if resp, _ := z.ask("files/copy", map[string]any{"session": "s1", "file": id}); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("copy: %d", resp.StatusCode)
	}
	if f := <-changed; len(f) != 1 || f[0].State != copyConverting {
		t.Fatalf("after the click %+v", f)
	}
	// One at a time, and one click per file.
	if resp, _ := z.ask("files/copy", map[string]any{"session": "s1", "file": id}); resp.StatusCode != http.StatusConflict {
		t.Fatalf("second click: %d", resp.StatusCode)
	}
	c := z.node.cmd()
	if c.Op != "convert" || c.URL != "" || c.DeviceID != "" {
		t.Fatalf("command %+v", c)
	}
	code, got, err := z.node.serve(c.SessionID, pagesStream(safecopy.StatusOK, 2))
	if err != nil || code != 200 || string(got) != pdfFile {
		t.Fatalf("node got %d %q %v", code, got, err)
	}
	if code, _, _ := z.node.serve(c.SessionID, nil); code != http.StatusNotFound {
		t.Fatalf("file given twice: %d", code)
	}

	f := z.result()
	if f.State != copyReady || f.Ticket == "" {
		t.Fatalf("result %+v", f)
	}
	for _, bad := range []map[string]any{
		{"session": "s1", "ticket": ""}, {"session": "s1", "ticket": id}, {"session": "s2", "ticket": f.Ticket}, {"ticket": f.Ticket},
	} {
		if resp, _ := z.ask("files/take", bad); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("take %v: %d", bad, resp.StatusCode)
		}
	}
	resp, pdf := z.ask("files/take", map[string]any{"session": "s1", "ticket": f.Ticket})
	if resp.StatusCode != 200 || !bytes.HasPrefix(pdf, []byte("%PDF-")) || bytes.Contains(pdf, []byte("original")) || bytes.Count(pdf, []byte("/DCTDecode")) != 2 {
		t.Fatalf("copy %d, %d bytes", resp.StatusCode, len(pdf))
	}
	if h := resp.Header; h.Get("Content-Type") != "application/pdf" || h.Get("Content-Disposition") != "attachment; filename=invoice.pdf" ||
		h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("headers %v", h)
	}
	if resp, _ := z.ask("files/take", map[string]any{"session": "s1", "ticket": f.Ticket}); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("ticket used twice: %d", resp.StatusCode)
	}
	if n := z.memory(); n != 0 {
		t.Fatalf("%d bytes still reserved", n)
	}
	r, ok := z.record(ruleSafeCopy)
	if !ok || r.Where != "isolation" || r.DeviceID != "d1" || r.Decision.Action != policy.ActionAllow || r.File == nil ||
		*r.File != (api.FlowFile{SHA256: sha256Hex([]byte(pdfFile)), Size: int64(len(pdfFile)), Type: "pdf", Outcome: copyDelivered}) {
		t.Fatalf("record %+v %+v", r, r.File)
	}
	if b, _ := json.Marshal(r); bytes.Contains(b, []byte("voice")) {
		t.Fatalf("the record names the file: %s", b)
	}
}

// TestSafeCopyBadNode: whatever a node sends that is not a whole stream of pages gives no copy.
func TestSafeCopyBadNode(t *testing.T) {
	good := pagesStream(safecopy.StatusOK, 1)
	for _, tc := range []struct {
		name   string
		stream []byte
		reason string
	}{
		{"empty", nil, copyFailed},
		{"a PDF instead of pixels", []byte("%PDF-1.7 evil"), copyFailed},
		{"cut", good[:len(good)/2], copyFailed},
		{"huge page", deflated([]byte{0x7f, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff}), copyFailed},
		{"no pages", pagesStream(safecopy.StatusOK, 0), copyFailed},
		{"too many pages", pagesStream(safecopy.StatusOK, safecopy.MaxPages+1), copyFailed},
		{"password", pagesStream(safecopy.StatusPassword, 0), copyPassword},
		{"pages, then refused", pagesStream(safecopy.StatusTooLarge, 1), copyTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			z := newCopyFixture(t, safeCopyWeb(), attachment("attachment; filename=a.pdf", pdfFile))
			z.open("/x")
			_, files := z.files(0)
			z.ask("files/copy", map[string]any{"session": "s1", "file": files[0].ID})
			_, _, _ = z.node.serve(z.node.cmd().SessionID, tc.stream)
			if f := z.result(); f.State != copyRefused || f.Reason != tc.reason || f.Ticket != "" {
				t.Fatalf("result %+v", f)
			}
			waitFor(t, func() bool { return z.memory() == 0 })
			if r, ok := z.record(ruleSafeCopy); !ok || r.Decision.Action != policy.ActionBlock || r.File.Outcome != tc.reason {
				t.Fatalf("record %+v", r)
			}
		})
	}
}

// TestSafeCopyCapture: which answers become files, and what the remote browser gets.
func TestSafeCopyCapture(t *testing.T) {
	png := "\x89PNG\r\n\x1a\nrest"
	reply := func(ct, cd, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", ct)
			if cd != "" {
				w.Header().Set("Content-Disposition", cd)
			}
			_, _ = io.WriteString(w, body)
		}
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = io.WriteString(zw, pdfFile)
	_ = zw.Close()
	big := "%PDF-" + strings.Repeat("x", safecopy.MaxFile)
	malware := safeCopyWeb()
	malware.Malware.Downloads = true
	readonly := safeCopyWeb()
	readonly.Rules[0].Action = policy.ActionReadOnly
	off := webWith(policy.ActionIsolate)
	dlpWeb := safeCopyWeb()
	dlpWeb.DLP = []policy.DLPRule{{ID: "words", Patterns: []string{"original"}, Action: policy.ActionBlock, Downloads: true, BlockUnscanned: true}}

	for _, tc := range []struct {
		name   string
		web    policy.WebPolicy
		site   http.HandlerFunc
		hdr    []string
		av     string // "", "ok" or "down"
		code   int
		state  string // "" for no file
		reason string
		typ    string
	}{
		{name: "pdf in the page", site: reply("application/pdf", "", pdfFile), state: copyOffered, typ: "pdf"},
		{name: "picture in the page", site: reply("image/png", "", png), state: copyOffered, typ: "png"},
		{name: "gzip", site: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/pdf")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gz.Bytes())
		}, state: copyOffered, typ: "pdf"},
		{name: "plain HTTP navigation", site: reply("application/pdf", "", pdfFile), hdr: []string{"Accept: text/html,*/*"}, state: copyOffered, typ: "pdf"},
		{name: "page", site: reply("text/html", "", "<p>")},
		{name: "sub-resource", site: reply("image/png", "", png), hdr: []string{"Sec-Fetch-Mode: no-cors", "Sec-Fetch-Dest: image"}},
		{name: "program", site: reply("application/pdf", "", "MZ program"), state: copyRefused, reason: copyUnsupported},
		{name: "svg picture is no news", site: reply("image/svg+xml", "", "<svg/>")},
		{name: "too large", site: reply("application/pdf", "", big), state: copyRefused, reason: copyTooLarge},
		{name: "policy off", web: off, site: reply("application/pdf", "", pdfFile)},
		{name: "read-only host", web: readonly, site: reply("application/pdf", "", pdfFile), code: 403},
		{name: "clean", web: malware, av: "ok", site: reply("application/pdf", "", pdfFile), state: copyOffered, typ: "pdf"},
		{name: "scanner down", web: malware, av: "down", site: reply("application/pdf", "", pdfFile), state: copyRefused, reason: copyUnscanned, typ: "pdf"},
		{name: "dlp", web: dlpWeb, site: reply("application/pdf", "", "%PDF-1.7\nstream\nBT (original) Tj ET\nendstream\n"), code: 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			web := tc.web
			if !web.Inspect {
				web = safeCopyWeb()
			}
			z := newCopyFixture(t, web, tc.site)
			switch tc.av {
			case "ok":
				z.e.av = clamd{addr: fakeClamd(t, eicarReply)}
			case "down":
				z.e.av = clamd{addr: "127.0.0.1:1"}
			}
			if tc.code == 0 {
				tc.code = 200
			}
			code, body := z.open("/doc/file.pdf", tc.hdr...)
			if code != tc.code {
				t.Fatalf("remote browser got %d", code)
			}
			if tc.reason == copyTooLarge && body != big {
				t.Fatalf("remote browser got %d bytes, want %d", len(body), len(big))
			}
			_, files := z.e.copies.list(context.Background(), "s1", 0)
			if tc.state == "" {
				if len(files) != 0 {
					t.Fatalf("files %+v", files)
				}
			} else {
				if len(files) != 1 || files[0].State != tc.state || files[0].Reason != tc.reason || files[0].Name != "file.pdf" {
					t.Fatalf("files %+v", files)
				}
				z.e.copies.mu.Lock()
				typ := string(z.e.copies.sessions["s1"].files[0].Type)
				z.e.copies.mu.Unlock()
				if typ != tc.typ {
					t.Fatalf("type %q", typ)
				}
			}
			want := 0
			if tc.state == copyOffered {
				z.e.copies.mu.Lock()
				want = len(z.e.copies.sessions["s1"].files[0].data)
				z.e.copies.mu.Unlock()
			}
			if n := z.memory(); n != want {
				t.Fatalf("%d bytes reserved, want %d", n, want)
			}
			if tc.state == copyOffered {
				z.e.iso.end("s1", "test", false)
				if n := z.memory(); n != 0 {
					t.Fatalf("%d bytes reserved after the session", n)
				}
			}
		})
	}
}

// TestSafeCopyInfected: a file with a signature is blocked for the remote browser too.
func TestSafeCopyInfected(t *testing.T) {
	web := safeCopyWeb()
	web.Malware.Downloads = true
	z := newCopyFixture(t, web, attachment("attachment; filename=a.pdf", pdfFile))
	z.e.av = clamd{addr: fakeClamd(t, func([]byte) string { return "stream: Test.Sig FOUND" })}
	if code, body := z.open("/x"); code != 403 || strings.Contains(body, "original") {
		t.Fatalf("%d %q", code, body)
	}
	if _, files := z.files(0); len(files) != 0 {
		t.Fatalf("offered %+v", files)
	}
	if _, ok := z.record("malware:Test.Sig"); !ok || z.memory() != 0 {
		t.Fatal("no record, or memory kept")
	}
}

// TestSafeCopyViewerAccess: only the device of the session, on its site, with the policy on.
func TestSafeCopyViewerAccess(t *testing.T) {
	z := newCopyFixture(t, safeCopyWeb(), attachment("attachment; filename=a.pdf", pdfFile))
	z.open("/x")
	set := func(f func(s *isoSession)) {
		z.e.iso.mu.Lock()
		defer z.e.iso.mu.Unlock()
		f(z.e.iso.sessions["s1"])
	}
	status := func() int {
		resp, _ := z.ask("files", map[string]any{"session": "s1"})
		return resp.StatusCode
	}
	if c := status(); c != 200 {
		t.Fatalf("own session: %d", c)
	}
	set(func(s *isoSession) { s.deviceID = "d2" })
	if c := status(); c != 404 {
		t.Fatalf("another device's session: %d", c)
	}
	set(func(s *isoSession) { s.deviceID, s.host = "d1", "other.example" })
	if c := status(); c != 404 {
		t.Fatalf("another site's session: %d", c)
	}
	set(func(s *isoSession) { s.host = "example.com" })
	if resp, _ := z.ask("files/other", map[string]any{"session": "s1"}); resp.StatusCode == 200 {
		t.Fatal("unknown operation")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/.opensase/isolate/files/take", nil)
	resp, err := z.viewer.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Fatal("GET took a file")
	}

	// A poll that waits when the session ends answers at once.
	v, _ := z.files(0)
	done := make(chan int, 1)
	go func() {
		resp, _ := z.ask("files", map[string]any{"session": "s1", "seen": v})
		done <- resp.StatusCode
	}()
	time.Sleep(50 * time.Millisecond)
	z.e.iso.end("s1", "test", false)
	select {
	case c := <-done:
		if c != 404 {
			t.Fatalf("poll of an ended session: %d", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("poll still waiting")
	}
	z.e.copies.mu.Lock()
	defer z.e.copies.mu.Unlock()
	if len(z.e.copies.sessions) != 0 || z.e.copies.used != 0 {
		t.Fatalf("left %+v, %d bytes", z.e.copies.sessions, z.e.copies.used)
	}
}

// TestSafeCopyCancelled: closing the page during a conversion stops it and frees everything.
func TestSafeCopyCancelled(t *testing.T) {
	z := newCopyFixture(t, safeCopyWeb(), attachment("attachment; filename=a.pdf", pdfFile))
	z.open("/x")
	_, files := z.files(0)
	z.ask("files/copy", map[string]any{"session": "s1", "file": files[0].ID})
	id := z.node.cmd().SessionID
	pr, pw := io.Pipe()
	defer pw.Close()
	req, _ := http.NewRequest(http.MethodPost, "https://edge/v1/isolation/conversions/"+id, pr)
	resp, err := z.node.cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	z.e.iso.end("s1", "test", false)
	ended := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, resp.Body); close(ended) }()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the node's request is still open")
	}
	waitFor(t, func() bool {
		z.e.iso.mu.Lock()
		defer z.e.iso.mu.Unlock()
		return z.e.iso.converting == 0 && len(z.e.iso.conversions) == 0 && len(z.e.iso.convDevices) == 0
	})
	if n := z.memory(); n != 0 {
		t.Fatalf("%d bytes still reserved", n)
	}
}

// TestSafeCopyNoConverter: no node with a converter, or none free.
func TestSafeCopyNoConverter(t *testing.T) {
	z := newCopyFixture(t, safeCopyWeb(), attachment("attachment; filename=a.pdf", pdfFile))
	z.e.iso.mu.Lock()
	z.e.iso.nodes["n1"].converting = maxNodeConversions
	z.e.iso.mu.Unlock()
	z.open("/x")
	_, files := z.files(0)
	z.ask("files/copy", map[string]any{"session": "s1", "file": files[0].ID})
	if f := z.result(); f.State != copyRefused || f.Reason != copyBusy {
		t.Fatalf("result %+v", f)
	}
	if n := z.memory(); n != 0 {
		t.Fatalf("%d bytes still reserved", n)
	}
}

func TestConversionOtherNode(t *testing.T) {
	h, _ := newTestHub(t, "n1", "n2")
	n1 := attachNode(t, h, "n1", api.IsolationHello{Slots: 1, Free: 1, Convert: true})
	n2 := attachNode(t, h, "n2", api.IsolationHello{Slots: 1, Free: 1})
	type result struct {
		st  safecopy.Status
		err error
	}
	res := make(chan result, 1)
	go func() {
		_, st, err := h.convert(context.Background(), []byte("file"), func(int) bool { return true })
		res <- result{st, err}
	}()
	id := n1.cmd().SessionID
	if code, _, _ := n2.serve(id, nil); code != http.StatusNotFound {
		t.Fatalf("another node got the file: %d", code)
	}
	if code, got, err := n1.serve(id, pagesStream(safecopy.StatusOK, 1)); code != 200 || string(got) != "file" || err != nil {
		t.Fatalf("%d %q %v", code, got, err)
	}
	if r := <-res; r.err != nil || r.st != safecopy.StatusOK {
		t.Fatalf("%+v", r)
	}
	// A node that is lost, or never asks for the file.
	go func() {
		_, st, err := h.convert(context.Background(), []byte("file"), func(int) bool { return true })
		res <- result{st, err}
	}()
	n1.cmd()
	_ = n1.nc.Close()
	if r := <-res; r.err == nil {
		t.Fatal("no error from a lost node")
	}
}

func TestCopyStore(t *testing.T) {
	never := func(copyInfo) { t.Error("expired called") }
	s := newCopyStore()
	s.max = 100
	add := func(n int) bool {
		if !s.reserve(n) {
			return false
		}
		s.offer("s", copyInfo{Name: fmt.Sprint(n)}, make([]byte, n))
		return true
	}
	if !add(10) || !add(20) || !add(30) || s.used != 60 {
		t.Fatalf("used %d", s.used)
	}
	if add(50) {
		t.Fatal("more memory than the limit")
	}
	_, l := s.list(context.Background(), "s", 0)
	if _, _, ok := s.begin("s", l[0].ID); !ok {
		t.Fatal("begin")
	}
	// The fourth file replaces the oldest that is not being converted.
	add(5)
	if _, l = s.list(context.Background(), "s", 0); len(l) != 3 || l[0].Name != "10" || l[1].Name != "30" || l[2].Name != "5" || s.used != 45 {
		t.Fatalf("%+v used %d", l, s.used)
	}
	// Growth after the end of a conversion is refused.
	mem := &reservation{store: s}
	if !mem.grow(7) || mem.close() != 7 || mem.grow(1) {
		t.Fatal("reservation")
	}
	if _, ok := s.finish("s", l[0].ID, make([]byte, 7), 7, "", never); !ok || s.used != 42 {
		t.Fatalf("finish, used %d", s.used)
	}
	if _, ok := s.finish("s", l[0].ID, nil, 0, "", never); ok {
		t.Fatal("finished twice")
	}
	s.dismiss("s", l[1].ID)
	if s.used != 12 {
		t.Fatalf("used %d after dismiss", s.used)
	}
	s.drop("s")
	s.drop("s")
	if s.used != 0 || len(s.sessions) != 0 {
		t.Fatalf("used %d after drop", s.used)
	}

	// A ticket that nobody uses expires, once.
	s.ttl = 20 * time.Millisecond
	add(10)
	_, l = s.list(context.Background(), "s", 0)
	s.begin("s", l[0].ID)
	expired := make(chan copyInfo, 2)
	s.finish("s", l[0].ID, []byte("pdf"), 0, "", func(in copyInfo) { expired <- in })
	_, l = s.list(context.Background(), "s", 0)
	<-expired
	if _, _, ok := s.take("s", l[0].Ticket); ok {
		t.Fatal("expired ticket worked")
	}
	if _, l = s.list(context.Background(), "s", 0); l[0].State != copyRefused || l[0].Reason != copyExpired || s.used != 0 {
		t.Fatalf("%+v used %d", l, s.used)
	}
}

func TestCopyName(t *testing.T) {
	for _, tc := range []struct{ cd, path, want, copy string }{
		{`attachment; filename="report.pdf"`, "/x", "report.pdf", "report.pdf"},
		{`attachment; filename*=UTF-8''fattura%20n.%C2%B01.pdf`, "/x", "fattura n.°1.pdf", "fattura n.°1.pdf"},
		{"", "/a/b/scan.png", "scan.png", "scan.pdf"},
		{"", "/", "document", "document.pdf"},
		{`attachment; filename="..\\..\\evil.pdf"`, "/", "evil.pdf", "evil.pdf"},
		{"attachment; filename*=UTF-8''inv%E2%80%AEfdp.exe", "/", "invfdp.exe", "invfdp.pdf"},
		{"attachment; filename*=UTF-8''a%0D%0Ab%00.pdf", "/", "ab.pdf", "ab.pdf"},
		{`attachment; filename=".pdf"`, "/", "pdf", "pdf.pdf"},
		{`attachment; filename="<img src=x>.pdf"`, "/", "img src=x.pdf", "img src=x.pdf"},
		{`attachment; filename="` + strings.Repeat("a", 300) + `.pdf"`, "/", strings.Repeat("a", 76) + ".pdf", strings.Repeat("a", 76) + ".pdf"},
	} {
		resp := &http.Response{Header: http.Header{"Content-Disposition": {tc.cd}}, Request: &http.Request{URL: &url.URL{Path: tc.path}}}
		got := copyName(resp)
		if got != tc.want || copyFileName(got) != tc.copy {
			t.Errorf("%q %q: %q -> %q", tc.cd, tc.path, got, copyFileName(got))
		}
	}
}

// TestSafeCopyFromSession: a request of the remote browser cannot use the viewer's paths, even
// with the session's ID, which its node knows.
func TestSafeCopyFromSession(t *testing.T) {
	z := newCopyFixture(t, safeCopyWeb(), attachment("attachment; filename=a.pdf", pdfFile))
	_, c := z.connect("s1", "example.com:443")
	if code, body, err := z.request(c, "example.com", "POST", "example.com", "/.opensase/isolate/files", `{"session":"s1"}`); err == nil && strings.Contains(body, `"version"`) {
		t.Fatalf("answered %d %q", code, body)
	}
}
