package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/yuky2020/opensase/internal/isolation"

	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

// Frame is one JPEG rendering of the isolated page.
type Frame struct {
	JPEG []byte
}

// Browser is one isolated browser, showing one tab.
type Browser interface {
	// Frames delivers renderings of the page. Slow readers miss frames; they never block the
	// browser.
	Frames() <-chan Frame
	// Input applies one validated viewer message.
	Input(ctx context.Context, in Input) error
	// Locations delivers the address of the page after each top-level navigation.
	Locations() <-chan string
	// Done closes when the browser has gone (closed, crashed or killed).
	Done() <-chan struct{}
	// Close stops the browser and discards all of its state.
	Close() error
}

// LaunchOptions describe one isolated browser.
type LaunchOptions struct {
	// URL is the first page. Its host also locks the session: top-level navigations to other
	// sites fail, so a ticket for one site cannot become a general browser.
	URL           string
	Width, Height int64
	// ReadOnly lets only reads leave the remote browser: requests with another method or a
	// body, and WebSockets, fail (ADR-0057 read-only, applied inside isolation).
	ReadOnly bool
}

// Launcher starts isolated browsers.
type Launcher interface {
	Launch(ctx context.Context, opts LaunchOptions) (Browser, error)
}

// ChromeConfig configures how Chromium runs.
type ChromeConfig struct {
	// Mode is "docker" (one container per session, the default for production) or "local"
	// (a Chromium process on the node itself: development and tests only).
	Mode string
	// ExecPath is the Chromium binary for local mode ("" finds one).
	ExecPath string
	// Image is the container image for docker mode; it must start Chromium with remote
	// debugging on port 9222 (for example chromedp/headless-shell).
	Image string
	// Runtime is the container runtime for docker mode, such as "runsc" for gVisor ("" uses
	// Docker's default runtime).
	Runtime string
	// Network is the Docker network of the containers: one that reaches the internet only
	// through the Edge web path, never tenant networks or the Control Plane.
	Network string
	// Memory and CPUs limit each container ("512m", "1").
	Memory, CPUs string
	// Proxy, when set, is Chromium's --proxy-server: the egress path of the remote browser.
	Proxy string
	// NoSandbox turns Chromium's own sandbox off. Only for containers that cannot run it; the
	// container is then the only boundary.
	NoSandbox bool
	// Quality is the JPEG quality of frames, 1 to 100 (default 60): the main bandwidth knob.
	Quality int64
	// Log receives operational messages.
	Log *slog.Logger
}

// NewChromeLauncher returns a Launcher for cfg.
func NewChromeLauncher(cfg ChromeConfig) (Launcher, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Quality == 0 {
		cfg.Quality = 60
	}
	if cfg.Quality < 1 || cfg.Quality > 100 {
		return nil, fmt.Errorf("isolation: JPEG quality %d outside 1..100", cfg.Quality)
	}
	switch cfg.Mode {
	case "local":
	case "docker", "":
		cfg.Mode = "docker"
		if cfg.Image == "" {
			return nil, errors.New("isolation: docker mode needs an image")
		}
		if cfg.Memory == "" {
			cfg.Memory = "768m"
		}
		if cfg.CPUs == "" {
			cfg.CPUs = "1"
		}
	default:
		return nil, fmt.Errorf("isolation: unknown launcher mode %q", cfg.Mode)
	}
	return &chromeLauncher{cfg: cfg}, nil
}

type chromeLauncher struct{ cfg ChromeConfig }

// CheckNetwork reports a problem with the docker launcher's session network, or nil: session
// containers must not reach each other, or a page that escapes Chromium in one session could
// drive another session's browser through its DevTools port.
func CheckNetwork(ctx context.Context, network string) error {
	if network == "" {
		network = "bridge"
	}
	out, err := exec.CommandContext(ctx, "docker", "network", "inspect", network, //nolint:gosec // G204: fixed binary; network from the operator's flag
		"--format", `{{index .Options "com.docker.network.bridge.enable_icc"}}|{{.Driver}}`).Output()
	if err != nil {
		return fmt.Errorf("isolation: inspect network %q: %w", network, err)
	}
	icc, driver, _ := strings.Cut(strings.TrimSpace(string(out)), "|")
	if driver == "bridge" && icc != "false" {
		return fmt.Errorf("isolation: network %q lets session containers reach each other; create one with "+
			"docker network create -o com.docker.network.bridge.enable_icc=false <name> and pass -network", network)
	}
	return nil
}

// chromeFlags are the Chromium switches of every isolated browser, beyond chromedp's
// defaults: no extensions, sync, first-run or background networking, no password manager.
func (l *chromeLauncher) chromeFlags() []string {
	f := []string{
		"--disable-extensions", "--disable-sync", "--no-first-run", "--no-default-browser-check",
		"--disable-background-networking", "--disable-component-update", "--disable-default-apps",
		"--disable-features=PasswordManagerOnboarding,AutofillServerCommunication,MediaRouter",
		"--password-store=basic", "--disable-breakpad", "--mute-audio",
		// WebRTC only through the proxy: no direct UDP that would skip the egress path.
		"--force-webrtc-ip-handling-policy", "--webrtc-ip-handling-policy=disable_non_proxied_udp",
	}
	if l.cfg.Proxy != "" {
		f = append(f, "--proxy-server="+l.cfg.Proxy)
	}
	if l.cfg.NoSandbox {
		f = append(f, "--no-sandbox")
	}
	return f
}

func (l *chromeLauncher) Launch(ctx context.Context, o LaunchOptions) (Browser, error) {
	if err := isolation.CheckTargetURL(o.URL); err != nil {
		return nil, err
	}
	targetURL, width, height := o.URL, o.Width, o.Height
	// The browser lives until Close, not until the request that launched it ends.
	base := context.WithoutCancel(ctx)
	var (
		allocCtx    context.Context
		allocCancel context.CancelFunc
		cleanup     func()
	)
	switch l.cfg.Mode {
	case "local":
		opts := []chromedp.ExecAllocatorOption{chromedp.Headless, chromedp.DisableGPU, chromedp.WindowSize(int(width), int(height))}
		if l.cfg.ExecPath != "" {
			opts = append(opts, chromedp.ExecPath(l.cfg.ExecPath))
		}
		for _, fl := range l.chromeFlags() {
			name, val, ok := strings.Cut(strings.TrimPrefix(fl, "--"), "=")
			if ok {
				opts = append(opts, chromedp.Flag(name, val))
			} else {
				opts = append(opts, chromedp.Flag(name, true))
			}
		}
		allocCtx, allocCancel = chromedp.NewExecAllocator(base, opts...)
		cleanup = func() {}
	default:
		id, wsBase, err := l.startContainer(ctx)
		if err != nil {
			return nil, err
		}
		allocCtx, allocCancel = remote.NewAllocator(base, wsBase)
		cleanup = func() { l.removeContainer(base, id) }
	}
	tabCtx, tabCancel := chromedp.NewContext(allocCtx)
	b := &chromeBrowser{
		ctx: tabCtx, log: l.cfg.Log, width: width, height: height, lock: hostOf(targetURL), readOnly: o.ReadOnly,
		paused: make(chan *fetch.EventRequestPaused, 256), quality: l.cfg.Quality,
		frames: make(chan Frame, 2), locations: make(chan string, 4), acks: make(chan int64, 8), popups: make(chan *target.Info, 4),
		done: make(chan struct{}),
	}
	b.stop = func() { tabCancel(); allocCancel(); cleanup() }
	if err := b.start(targetURL); err != nil {
		_ = b.Close()
		return nil, err
	}
	return b, nil
}

// startContainer runs one Chromium container and returns its id and the base URL of its
// DevTools endpoint, published on the node's loopback only.
func (l *chromeLauncher) startContainer(ctx context.Context) (string, string, error) {
	args := []string{"run", "-d", "--rm",
		"--publish", "127.0.0.1::9222",
		"--memory", l.cfg.Memory, "--memory-swap", l.cfg.Memory, "--cpus", l.cfg.CPUs,
		"--pids-limit", "512", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m",
		"--label", "opensase.isolation=1",
		// The root file system is read-only: Chromium's profile and crash handler use /tmp.
		"--env", "HOME=/tmp", "--env", "XDG_CONFIG_HOME=/tmp/.config", "--env", "XDG_CACHE_HOME=/tmp/.cache",
	}
	if l.cfg.Runtime != "" {
		args = append(args, "--runtime", l.cfg.Runtime)
	}
	if l.cfg.Network != "" {
		args = append(args, "--network", l.cfg.Network)
	}
	args = append(args, l.cfg.Image)
	args = append(args, l.chromeFlags()...)
	out, err := exec.CommandContext(ctx, "docker", args...).Output() //nolint:gosec // G204: fixed binary; arguments from the operator's flags
	if err != nil {
		return "", "", fmt.Errorf("isolation: start container: %w", err)
	}
	id := strings.TrimSpace(string(out))
	port, err := exec.CommandContext(ctx, "docker", "port", id, "9222/tcp").Output() //nolint:gosec // G204: fixed binary; id is the container docker run returned
	if err != nil {
		l.removeContainer(ctx, id)
		return "", "", fmt.Errorf("isolation: container port: %w", err)
	}
	addr := strings.TrimSpace(strings.SplitN(string(port), "\n", 2)[0])
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		l.removeContainer(ctx, id)
		return "", "", fmt.Errorf("isolation: container DevTools on %q, not loopback", addr)
	}
	// Chromium needs a moment before DevTools answers.
	base := "http://" + addr
	deadline := time.Now().Add(20 * time.Second)
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/json/version", nil) //nolint:gosec // G704: base is the container's port on 127.0.0.1, checked above
		resp, err := http.DefaultClient.Do(req)                                              //nolint:gosec // G704: as above
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return id, base, nil
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			l.removeContainer(ctx, id)
			if err == nil {
				err = errors.New("no answer")
			}
			return "", "", fmt.Errorf("isolation: container DevTools did not answer: %w", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// removeContainer removes a session container, even when ctx has ended.
func (l *chromeLauncher) removeContainer(ctx context.Context, id string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "docker", "rm", "-f", id).Run(); err != nil { //nolint:gosec // G204: fixed binary; id from docker run
		l.cfg.Log.Warn("isolation: remove container", "id", id, "err", err)
	}
}

type chromeBrowser struct {
	ctx           context.Context
	log           *slog.Logger
	width, height int64
	frames        chan Frame
	locations     chan string
	acks          chan int64
	popups        chan *target.Info
	done          chan struct{}
	stop          func()
	closeOnce     sync.Once
	lock          string // the session's site
	readOnly      bool
	quality       int64
	mainFrame     cdp.FrameID
	paused        chan *fetch.EventRequestPaused
	mu            sync.Mutex // serialises input
}

func (b *chromeBrowser) Frames() <-chan Frame     { return b.frames }
func (b *chromeBrowser) Done() <-chan struct{}    { return b.done }
func (b *chromeBrowser) Locations() <-chan string { return b.locations }

func (b *chromeBrowser) Close() error {
	b.closeOnce.Do(func() {
		b.stop()
		close(b.done)
	})
	return nil
}

// start opens the tab, locks it down and starts the screencast.
func (b *chromeBrowser) start(targetURL string) error {
	// The first Run starts the browser and the tab; it must use the tab's own context.
	if err := chromedp.Do(b.ctx); err != nil {
		return fmt.Errorf("isolation: start browser: %w", err)
	}
	detached, err := chromedp.Detached(b.ctx)
	if err != nil {
		return err
	}
	go func() {
		select {
		case <-detached:
		case <-b.done:
			return
		}
		_ = b.Close()
	}()
	tab := chromedp.FromContext(b.ctx).Target
	if _, err := chromedp.CallBrowser(b.ctx, browser.SetDownloadBehavior, browser.SetDownloadBehaviorParams{Behavior: browser.SetDownloadBehaviorBehaviorDeny}); err != nil {
		return fmt.Errorf("isolation: deny downloads: %w", err)
	}
	// A file chooser is intercepted and never answered: no local file reaches the page.
	if _, err := chromedp.Call(b.ctx, page.SetInterceptFileChooserDialog, page.SetInterceptFileChooserDialogParams{Enabled: true}); err != nil {
		return fmt.Errorf("isolation: intercept file chooser: %w", err)
	}
	if _, err := chromedp.Call(b.ctx, emulation.SetDeviceMetricsOverride, emulation.SetDeviceMetricsOverrideParams{Width: b.width, Height: b.height, DeviceScaleFactor: 1}); err != nil {
		return fmt.Errorf("isolation: viewport: %w", err)
	}
	// Pop-ups and target=_blank open in the one streamed tab instead of a hidden one.
	// A new tab often has no URL yet when it is created: wait for the change that names it.
	var pendingMu sync.Mutex
	pending := map[target.ID]bool{}
	fold := func(info *target.Info) {
		select {
		case b.popups <- info:
		default:
		}
	}
	if err := chromedp.ListenBrowser(b.ctx, func(ev any) {
		switch e := ev.(type) {
		case *target.EventTargetCreated:
			if e.TargetInfo == nil || e.TargetInfo.Type != "page" || e.TargetInfo.TargetID == tab.TargetID {
				return
			}
			if isolation.CheckTargetURL(e.TargetInfo.URL) == nil {
				fold(e.TargetInfo)
				return
			}
			pendingMu.Lock()
			if len(pending) < 64 {
				pending[e.TargetInfo.TargetID] = true
			}
			pendingMu.Unlock()
		case *target.EventTargetInfoChanged:
			if e.TargetInfo == nil || isolation.CheckTargetURL(e.TargetInfo.URL) != nil {
				return
			}
			pendingMu.Lock()
			ok := pending[e.TargetInfo.TargetID]
			delete(pending, e.TargetInfo.TargetID)
			pendingMu.Unlock()
			if ok {
				fold(e.TargetInfo)
			}
		case *target.EventTargetDestroyed:
			pendingMu.Lock()
			delete(pending, e.TargetID)
			pendingMu.Unlock()
		}
	}); err != nil {
		return err
	}
	if _, err := chromedp.CallBrowser(b.ctx, target.SetDiscoverTargets, target.SetDiscoverTargetsParams{Discover: true}); err != nil {
		return fmt.Errorf("isolation: discover targets: %w", err)
	}
	if err := chromedp.Listen(b.ctx, func(ev any) {
		if e, ok := ev.(*page.EventFrameNavigated); ok && e.Frame != nil && e.Frame.ParentID == "" {
			select {
			case b.locations <- e.Frame.URL:
			default:
			}
			return
		}
		if e, ok := ev.(*page.EventScreencastFrame); ok {
			f := Frame{JPEG: bytes.Clone(e.Data)}
			select {
			case b.frames <- f:
			default: // viewer is slow: drop the frame
			}
			select {
			case b.acks <- e.SessionID:
			default:
			}
		}
	}); err != nil {
		return err
	}
	if err := b.guardRequests(); err != nil {
		return err
	}
	go b.loop()
	go b.decideRequests()
	quality := b.quality
	if _, err := chromedp.Call(b.ctx, page.StartScreencast, page.StartScreencastParams{
		Format: page.StartScreencastFormatJpeg, Quality: &quality, MaxWidth: b.width, MaxHeight: b.height, EveryNthFrame: 1,
	}); err != nil {
		return fmt.Errorf("isolation: screencast: %w", err)
	}
	if _, err := chromedp.Call(b.ctx, page.Navigate, page.NavigateParams{URL: targetURL}); err != nil {
		return fmt.Errorf("isolation: navigate: %w", err)
	}
	return nil
}

// loop acknowledges frames and folds pop-ups into the main tab; listeners must not call
// commands themselves.
func (b *chromeBrowser) loop() {
	for {
		select {
		case <-b.done:
			return
		case id := <-b.acks:
			_, _ = chromedp.Call(b.ctx, page.ScreencastFrameAck, page.ScreencastFrameAckParams{SessionID: id})
		case p := <-b.popups:
			_, _ = chromedp.CallBrowser(b.ctx, target.CloseTarget, target.CloseTargetParams{TargetID: p.TargetID})
			if isolation.CheckTargetURL(p.URL) == nil {
				_, _ = chromedp.Call(b.ctx, page.Navigate, page.NavigateParams{URL: p.URL})
			}
		}
	}
}

// Input runs on the tab's own context: chromedp commands need it, and Close ends it.
//
//nolint:contextcheck // chromedp commands run on the tab's context
func (b *chromeBrowser) Input(_ context.Context, in Input) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch in.Kind {
	case "mouse":
		p := input.DispatchMouseEventParams{X: in.X, Y: in.Y, Modifiers: in.Modifiers, ClickCount: in.Clicks}
		switch in.Event {
		case "down":
			p.Type = input.DispatchMouseEventTypeMousePressed
		case "up":
			p.Type = input.DispatchMouseEventTypeMouseReleased
		case "move":
			p.Type = input.DispatchMouseEventTypeMouseMoved
		case "wheel":
			// cdproto omits a zero delta, and Chromium refuses a wheel event without both.
			_, err := chromedp.Call(b.ctx, mouseWheel, wheelParams{
				Type: input.DispatchMouseEventTypeMouseWheel, X: in.X, Y: in.Y, Modifiers: in.Modifiers, DeltaX: in.DeltaX, DeltaY: in.DeltaY,
			})
			return err
		}
		switch in.Button {
		case "left":
			p.Button, p.Buttons = input.MouseButtonLeft, 1
		case "right":
			p.Button, p.Buttons = input.MouseButtonRight, 2
		case "middle":
			p.Button, p.Buttons = input.MouseButtonMiddle, 4
		default:
			p.Button = input.MouseButtonNone
		}
		_, err := chromedp.Call(b.ctx, input.DispatchMouseEvent, p)
		return err
	case "key":
		p := input.DispatchKeyEventParams{Key: in.Key, Code: in.Code, Modifiers: in.Modifiers, WindowsVirtualKeyCode: virtualKey(in.Key)}
		switch {
		case in.Event == "up":
			p.Type = input.DispatchKeyEventTypeKeyUp
		case in.Key == "Enter":
			p.Type, p.Text = input.DispatchKeyEventTypeKeyDown, "\r"
		case in.Text != "" && in.Modifiers&(2|4) == 0: // Ctrl or Meta: a shortcut, not text
			p.Type, p.Text, p.UnmodifiedText = input.DispatchKeyEventTypeKeyDown, in.Text, in.Text
		default:
			p.Type = input.DispatchKeyEventTypeRawKeyDown
		}
		_, err := chromedp.Call(b.ctx, input.DispatchKeyEvent, p)
		return err
	case "nav":
		switch in.Action {
		case "reload":
			_, err := chromedp.Call(b.ctx, page.Reload, page.ReloadParams{})
			return err
		case "back":
			return chromedp.Do(b.ctx, chromedp.NavigateBack())
		case "forward":
			return chromedp.Do(b.ctx, chromedp.NavigateForward())
		}
	case "go":
		_, err := chromedp.Call(b.ctx, page.Navigate, page.NavigateParams{URL: in.URL})
		return err
	case "size":
		b.width, b.height = in.Width, in.Height
		if _, err := chromedp.Call(b.ctx, emulation.SetDeviceMetricsOverride, emulation.SetDeviceMetricsOverrideParams{Width: in.Width, Height: in.Height, DeviceScaleFactor: 1}); err != nil {
			return err
		}
		_, _ = chromedp.Call(b.ctx, page.StopScreencast, cdp.Empty{})
		quality := b.quality
		_, err := chromedp.Call(b.ctx, page.StartScreencast, page.StartScreencastParams{
			Format: page.StartScreencastFormatJpeg, Quality: &quality, MaxWidth: in.Width, MaxHeight: in.Height, EveryNthFrame: 1,
		})
		return err
	}
	return ErrBadInput
}

// virtualKey is the Windows virtual key code Chromium needs to act on a non-text key.
func virtualKey(key string) int64 {
	switch key {
	case "Backspace":
		return 8
	case "Tab":
		return 9
	case "Enter":
		return 13
	case "Shift":
		return 16
	case "Control":
		return 17
	case "Alt":
		return 18
	case "Escape":
		return 27
	case " ":
		return 32
	case "PageUp":
		return 33
	case "PageDown":
		return 34
	case "End":
		return 35
	case "Home":
		return 36
	case "ArrowLeft":
		return 37
	case "ArrowUp":
		return 38
	case "ArrowRight":
		return 39
	case "ArrowDown":
		return 40
	case "Delete":
		return 46
	}
	if len(key) == 1 {
		c := key[0]
		switch {
		case c >= 'a' && c <= 'z':
			return int64(c - 'a' + 'A')
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			return int64(c)
		}
	}
	return 0
}

// guardRequests pauses every request of the tab so decideRequests can apply the site lock and
// read-only mode; WebSockets, which the Fetch domain does not see, are blocked outright in
// read-only mode.
func (b *chromeBrowser) guardRequests() error {
	tree, err := chromedp.Call(b.ctx, page.GetFrameTree, cdp.Empty{})
	if err != nil || tree.FrameTree == nil || tree.FrameTree.Frame == nil {
		return fmt.Errorf("isolation: frame tree: %w", err)
	}
	b.mainFrame = tree.FrameTree.Frame.ID
	if err := chromedp.Listen(b.ctx, func(ev any) {
		if e, ok := ev.(*fetch.EventRequestPaused); ok {
			select {
			case b.paused <- e:
			default:
				// Never leave a request paused for ever; decideRequests is far behind, so the
				// page is flooding requests: fail this one.
				go func() {
					_, _ = chromedp.Call(b.ctx, fetch.FailRequest, fetch.FailRequestParams{RequestID: e.RequestID, ErrorReason: network.ErrorReasonBlockedByClient})
				}()
			}
		}
	}); err != nil {
		return err
	}
	if b.readOnly {
		if _, err := chromedp.Call(b.ctx, network.Enable, network.EnableParams{}); err != nil {
			return fmt.Errorf("isolation: network: %w", err)
		}
		if _, err := chromedp.Call(b.ctx, network.SetBlockedURLs, network.SetBlockedURLsParams{URLPatterns: []*network.BlockPattern{
			{URLPattern: "ws://*:*/*", Block: true}, {URLPattern: "wss://*:*/*", Block: true},
		}}); err != nil {
			return fmt.Errorf("isolation: block WebSockets: %w", err)
		}
	}
	if _, err := chromedp.Call(b.ctx, fetch.Enable, fetch.EnableParams{Patterns: []*fetch.RequestPattern{{URLPattern: "*"}}}); err != nil {
		return fmt.Errorf("isolation: request guard: %w", err)
	}
	return nil
}

func (b *chromeBrowser) decideRequests() {
	for {
		select {
		case <-b.done:
			return
		case e := <-b.paused:
			if why := b.refuse(e); why != "" {
				b.log.Debug("isolation request refused", "why", why, "host", hostOf(e.Request.URL))
				_, _ = chromedp.Call(b.ctx, fetch.FailRequest, fetch.FailRequestParams{RequestID: e.RequestID, ErrorReason: network.ErrorReasonBlockedByClient})
				continue
			}
			_, _ = chromedp.Call(b.ctx, fetch.ContinueRequest, fetch.ContinueRequestParams{RequestID: e.RequestID})
		}
	}
}

// refuse returns why the paused request must fail, or "".
func (b *chromeBrowser) refuse(e *fetch.EventRequestPaused) string {
	if e.Request == nil {
		return "no request"
	}
	return refuseRequest(e.Request.Method, e.Request.HasPostData, e.Request.URL, e.ResourceType == network.ResourceTypeDocument && e.FrameID == b.mainFrame, b.lock, b.readOnly)
}

// refuseRequest is the request rule of an isolated browser: "" allows the request.
func refuseRequest(method string, body bool, rawURL string, topLevel bool, lock string, readOnly bool) string {
	if readOnly && (body || (method != "GET" && method != "HEAD" && method != "OPTIONS")) {
		return "read-only"
	}
	if topLevel {
		if isolation.CheckTargetURL(rawURL) != nil {
			return "scheme"
		}
		if !sameSite(hostOf(rawURL), lock) {
			return "site lock"
		}
	}
	return ""
}

// sameSite reports whether host belongs to the session's site lock: the host itself, one of
// its subdomains, or its parent when the lock is a www. host.
func sameSite(host, lock string) bool {
	if host == "" || lock == "" {
		return false
	}
	return host == lock || strings.HasSuffix(host, "."+lock) || lock == "www."+host ||
		(strings.HasPrefix(lock, "www.") && strings.HasSuffix(host, "."+strings.TrimPrefix(lock, "www.")))
}

// wheelParams is Input.dispatchMouseEvent for a wheel event, with both deltas always sent.
type wheelParams struct {
	Type      input.DispatchMouseEventType `json:"type"`
	X         float64                      `json:"x"`
	Y         float64                      `json:"y"`
	Modifiers int64                        `json:"modifiers"`
	DeltaX    float64                      `json:"deltaX"`
	DeltaY    float64                      `json:"deltaY"`
}

var mouseWheel = cdp.Command[wheelParams, cdp.Empty]{Method: input.CommandDispatchMouseEvent}
