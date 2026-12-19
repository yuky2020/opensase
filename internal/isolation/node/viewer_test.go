package node

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"

	"github.com/yuky2020/opensase/internal/isolation"
)

// TestViewerEndToEnd drives the viewer page (web/viewer.js) in one Chromium against a node
// whose isolated browser is another Chromium: frames reach the viewer, and a click and keys in
// the viewer reach the isolated page.
func TestViewerEndToEnd(t *testing.T) {
	exe := chromePath(t)
	var (
		mu    sync.Mutex
		typed string
	)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/report" {
			mu.Lock()
			typed = r.URL.Query().Get("v")
			mu.Unlock()
			return
		}
		fmt.Fprint(w, `<!doctype html><title>e2e</title><body style="margin:0">
<input id="q" style="position:absolute;left:0;top:0;width:600px;height:60px;font-size:30px">
<script>document.getElementById("q").addEventListener("input", e => { fetch("/report?v=" + encodeURIComponent(e.target.value)); });</script>`)
	}))
	defer site.Close()

	pub, priv := testKey(t)
	ver, err := isolation.NewVerifier([]ed25519.PublicKey{pub}, 0)
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewChromeLauncher(ChromeConfig{Mode: "local", ExecPath: exe, NoSandbox: os.Getenv("OPENSASE_TEST_CHROME_NOSANDBOX") != ""})
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(ManagerConfig{Launcher: l, Verifier: ver})
	if err != nil {
		t.Fatal(err)
	}
	node := httptest.NewTLSServer(NewServer(m, nil))
	defer node.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	go m.Run(ctx)

	tk, err := isolation.IssueTicket(priv, "t", "d", site.URL+"/", time.Now(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(ctx, append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(exe), chromedp.IgnoreCertErrors, chromedp.WindowSize(1000, 700))...)
	defer allocCancel()
	vctx, vcancel := chromedp.NewContext(allocCtx)
	defer vcancel()
	if err := chromedp.Do(vctx, chromedp.Navigate(isolation.OpenURL(node.URL, tk))); err != nil {
		t.Fatal(err)
	}
	// Frames arrive as blob: images.
	var src string
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		src, _ = chromedp.Run(vctx, chromedp.Evaluate[string](`document.getElementById("frame").src || ""`))
		if len(src) > 5 && src[:5] == "blob:" {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if len(src) < 5 || src[:5] != "blob:" {
		t.Fatalf("viewer shows no frame (src %q)", src)
	}
	// The address bar follows the isolated page.
	var addr string
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && addr != site.URL+"/" {
		addr, _ = chromedp.Run(vctx, chromedp.Evaluate[string](`document.getElementById("url").value`))
		time.Sleep(100 * time.Millisecond)
	}
	if addr != site.URL+"/" {
		t.Fatalf("address bar %q, want %q", addr, site.URL+"/")
	}
	// Click the remote input through the viewer, then type.
	if err := chromedp.Do(vctx, chromedp.MouseClickXY(50, 70), chromedp.KeyEvent("ok")); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := typed
		mu.Unlock()
		if got == "ok" {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	mu.Lock()
	got := typed
	mu.Unlock()
	if got != "ok" {
		t.Fatalf("isolated page got %q, want \"ok\"", got)
	}
	if dir := os.Getenv("OPENSASE_TEST_SCREENSHOT"); dir != "" {
		shot, err := chromedp.Run(vctx, chromedp.Action[[]byte](func(ctx context.Context, _ *chromedp.Target) ([]byte, error) {
			r, err := chromedp.Call(ctx, page.CaptureScreenshot, page.CaptureScreenshotParams{})
			return r.Data, err
		}))
		if err == nil {
			_ = os.WriteFile(dir+"/viewer.png", shot, 0o644)
		}
	}
}
