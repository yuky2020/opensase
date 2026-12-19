package node

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

// chromePath finds a Chromium for the integration test, or skips it.
func chromePath(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("short: no browser")
	}
	if p := os.Getenv("OPENSASE_TEST_CHROME"); p != "" {
		return p
	}
	for _, p := range []string{"chromium", "chromium-browser", "google-chrome", "/opt/google/chrome/chrome", "/opt/pw-browsers/chromium"} {
		if path, err := exec.LookPath(p); err == nil {
			return path
		}
	}
	t.Skip("no Chromium found (set OPENSASE_TEST_CHROME)")
	return ""
}

const testPage = `<!doctype html><title>start</title>
<input id="q" autofocus style="position:absolute;left:0;top:0;width:400px;height:40px">
<a id="pop" href="/second" target="_blank" style="position:absolute;left:0;top:100px">popup</a>
<a id="dl" href="/file.exe" download style="position:absolute;left:0;top:200px">download</a>
<a id="away" href="OTHER/away" style="position:absolute;left:0;top:300px">away</a>
<button id="post" style="position:absolute;left:0;top:400px">post</button>
<div style="height:5000px"></div>
<script>
window.addEventListener("scroll", () => { document.title = "scrolled"; });
document.getElementById("q").addEventListener("input", e => { document.title = "typed:" + e.target.value; });
document.getElementById("post").addEventListener("click", () => {
  fetch("/submit", {method: "POST", body: "secret"}).then(() => { document.title = "posted"; }, () => { document.title = "post-failed"; });
  try { const ws = new WebSocket("ws://" + location.host + "/ws"); ws.onerror = () => { document.title += "+ws-failed"; }; } catch (e) { document.title += "+ws-failed"; }
});
</script>`

func TestChromeLocal(t *testing.T) {
	exe := chromePath(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, testPage) })
	mux.HandleFunc("/submit", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") })
	mux.HandleFunc("/second", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<title>second</title>second") })
	mux.HandleFunc("/file.exe", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="file.exe"`)
		_, _ = w.Write([]byte("MZ"))
	})
	site := httptest.NewServer(mux)
	defer site.Close()

	l, err := NewChromeLauncher(ChromeConfig{Mode: "local", ExecPath: exe, NoSandbox: os.Getenv("OPENSASE_TEST_CHROME_NOSANDBOX") != ""})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	br, err := l.Launch(ctx, LaunchOptions{URL: site.URL + "/", Width: 800, Height: 600})
	if err != nil {
		t.Fatal(err)
	}
	defer br.Close()
	b := br.(*chromeBrowser)

	select {
	case f := <-b.Frames():
		if len(f.JPEG) < 3 || f.JPEG[0] != 0xff || f.JPEG[1] != 0xd8 {
			t.Fatalf("frame is not a JPEG: % x", f.JPEG[:min(4, len(f.JPEG))])
		}
	case <-ctx.Done():
		t.Fatal("no frame")
	}

	title := func() string {
		s, _ := chromedp.Run(b.ctx, chromedp.Title())
		return s
	}
	waitTitle := func(want string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if title() == want {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("title = %q, want %q", title(), want)
	}
	waitTitle("start")

	// Click into the input and type: the page sees the keys.
	for _, m := range []string{
		`{"t":"mouse","e":"down","x":20,"y":20,"b":"left","c":1}`,
		`{"t":"mouse","e":"up","x":20,"y":20,"b":"left","c":1}`,
		`{"t":"key","e":"down","key":"h","code":"KeyH","text":"h"}`,
		`{"t":"key","e":"up","key":"h","code":"KeyH"}`,
		`{"t":"key","e":"down","key":"i","code":"KeyI","text":"i"}`,
		`{"t":"key","e":"up","key":"i","code":"KeyI"}`,
		`{"t":"key","e":"down","key":"Backspace","code":"Backspace"}`,
		`{"t":"key","e":"up","key":"Backspace","code":"Backspace"}`,
	} {
		in, err := ParseInput([]byte(m), 800, 600)
		if err != nil {
			t.Fatalf("%s: %v", m, err)
		}
		if err := b.Input(ctx, in); err != nil {
			t.Fatalf("%s: %v", m, err)
		}
	}
	waitTitle("typed:h")

	// The wheel scrolls the page (Chromium wants both deltas, even a zero one).
	if err := b.Input(ctx, Input{Kind: "mouse", Event: "wheel", X: 300, Y: 300, DeltaY: 200}); err != nil {
		t.Fatalf("wheel: %v", err)
	}
	waitTitle("scrolled")
	if err := b.Input(ctx, Input{Kind: "mouse", Event: "wheel", X: 300, Y: 300, DeltaY: -5000}); err != nil {
		t.Fatalf("wheel: %v", err)
	}
	time.Sleep(300 * time.Millisecond)

	// A download is refused by the browser.
	click := func(x, y float64) {
		for _, e := range []string{"down", "up"} {
			if err := b.Input(ctx, Input{Kind: "mouse", Event: e, X: x, Y: y, Button: "left", Clicks: 1}); err != nil {
				t.Fatal(err)
			}
		}
	}
	home, _ := os.UserHomeDir()
	saved := filepath.Join(home, "Downloads", "file.exe")
	_, before := os.Stat(saved)
	click(10, 205)
	time.Sleep(2 * time.Second)
	if _, after := os.Stat(saved); before != nil && after == nil {
		_ = os.Remove(saved)
		t.Fatal("download reached the node's disk")
	}

	// A target=_blank link opens in the streamed tab.
	click(10, 105)
	waitTitle("second")

	// Navigation to a non-web URL is refused before it reaches the browser.
	if _, err := ParseInput([]byte(`{"t":"go","url":"file:///etc/passwd"}`), 800, 600); err == nil {
		t.Fatal("file URL accepted")
	}

	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-b.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("browser did not stop")
	}
}

// TestChromeLocalGuards checks the site lock and read-only mode inside the isolated browser.
func TestChromeLocalGuards(t *testing.T) {
	exe := chromePath(t)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<title>away</title>away")
	}))
	defer other.Close()
	// The other site is the same server under another name: localhost, not 127.0.0.1.
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	var (
		mu      sync.Mutex
		submits int
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, strings.Replace(testPage, "OTHER", otherURL, 1))
	})
	mux.HandleFunc("/submit", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		submits++
		mu.Unlock()
		fmt.Fprint(w, "ok")
	})
	site := httptest.NewServer(mux)
	defer site.Close()

	l, err := NewChromeLauncher(ChromeConfig{Mode: "local", ExecPath: exe, NoSandbox: os.Getenv("OPENSASE_TEST_CHROME_NOSANDBOX") != ""})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	br, err := l.Launch(ctx, LaunchOptions{URL: site.URL + "/", Width: 800, Height: 600, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer br.Close()
	b := br.(*chromeBrowser)
	title := func() string {
		s, _ := chromedp.Run(b.ctx, chromedp.Title())
		return s
	}
	waitTitle := func(want string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if title() == want {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("title = %q, want %q", title(), want)
	}
	click := func(x, y float64) {
		for _, e := range []string{"down", "up"} {
			if err := b.Input(ctx, Input{Kind: "mouse", Event: e, X: x, Y: y, Button: "left", Clicks: 1}); err != nil {
				t.Fatal(err)
			}
		}
	}
	waitTitle("start")
	click(10, 410) // POST and WebSocket
	waitTitle("post-failed+ws-failed")
	mu.Lock()
	n := submits
	mu.Unlock()
	if n != 0 {
		t.Fatalf("read-only isolated browser sent %d POSTs", n)
	}
	click(10, 305) // link to another site
	time.Sleep(2 * time.Second)
	if got := title(); got == "away" {
		t.Fatal("site lock let the tab navigate to another site")
	}
	if err := b.Input(ctx, Input{Kind: "go", URL: otherURL + "/"}); err != nil {
		t.Logf("go: %v", err)
	}
	time.Sleep(2 * time.Second)
	if got := title(); got == "away" {
		t.Fatal("site lock let a typed address open another site")
	}
}

// TestDockerLauncher runs one session in a container: OPENSASE_TEST_DOCKER_IMAGE names the
// image (chromedp/headless-shell:stable), OPENSASE_TEST_DOCKER_URL a page the container can
// reach (default https://example.com/).
func TestDockerLauncher(t *testing.T) {
	image := os.Getenv("OPENSASE_TEST_DOCKER_IMAGE")
	if image == "" || testing.Short() {
		t.Skip("set OPENSASE_TEST_DOCKER_IMAGE")
	}
	target := os.Getenv("OPENSASE_TEST_DOCKER_URL")
	if target == "" {
		target = "https://example.com/"
	}
	l, err := NewChromeLauncher(ChromeConfig{Mode: "docker", Image: image, Runtime: os.Getenv("OPENSASE_TEST_DOCKER_RUNTIME")})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	b, err := l.Launch(ctx, LaunchOptions{URL: target, Width: 1024, Height: 600, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	select {
	case f := <-b.Frames():
		if len(f.JPEG) < 2 || f.JPEG[0] != 0xff {
			t.Fatal("not a JPEG")
		}
	case <-ctx.Done():
		t.Fatal("no frame from the container")
	}
	cb := b.(*chromeBrowser)
	var loc string
	for range 50 {
		loc, err = chromedp.Run(cb.ctx, chromedp.Location())
		if err == nil && hostOf(loc) == hostOf(target) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil || hostOf(loc) != hostOf(target) {
		t.Fatalf("location %q, %v", loc, err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	out, _ := exec.Command("docker", "ps", "-q", "--filter", "label=opensase.isolation=1").Output()
	if len(strings.TrimSpace(string(out))) != 0 {
		t.Fatalf("containers left: %s", out)
	}
}
