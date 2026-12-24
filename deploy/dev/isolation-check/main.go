// Command isolation-check is the dev stack's headless viewer for browser isolation
// (ADR-0059, deploy/dev/e2e.sh section 17). It runs inside the client container and does what
// viewer.js does in a browser: it opens an isolated URL through the tunnel, checks the viewer
// page, starts the remote browser session with a WebRTC offer and counts the video frames that
// arrive. It prints one line per check; the exit status is 0 only when all of them pass.
// Development and test tool only.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pion/rtp/codecs"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media/samplebuilder"
)

func main() {
	if err := run(); err != nil {
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
}

type config struct {
	url, connect, caFile, iface string
	frames                      int
	timeout                     time.Duration
	end                         bool
	safeCopy                    bool
}

func run() error {
	var c config
	flag.StringVar(&c.url, "url", "https://isolated.test/", "isolated URL to open")
	flag.StringVar(&c.connect, "connect", "", "host:port to dial instead of resolving the URL's host (like curl --connect-to)")
	flag.StringVar(&c.caFile, "ca", "/tmp/inspect.crt", "tenant inspection root (PEM)")
	flag.StringVar(&c.iface, "iface", "", "tunnel interface for WebRTC (default: any)")
	flag.IntVar(&c.frames, "frames", 10, "decoded frames to wait for")
	flag.DurationVar(&c.timeout, "timeout", 90*time.Second, "overall timeout")
	flag.BoolVar(&c.end, "end", true, "end the session at the end, like closing the tab")
	flag.BoolVar(&c.safeCopy, "safe-copy", false, "take a safe copy of the first file that the site offers (ADR-0073)")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()

	u, err := url.Parse(c.url)
	if err != nil || u.Scheme != "https" {
		return fmt.Errorf("-url must be https: %q", c.url)
	}
	hc, err := httpClient(c)
	if err != nil {
		return err
	}

	// 1. A navigation gets the viewer page, with its headers.
	ticket, err := viewer(ctx, hc, c.url)
	if err != nil {
		return err
	}
	// 2. Anything else from the isolated host is refused.
	code, err := get(ctx, hc, u.Scheme+"://"+u.Host+"/logo.png", map[string]string{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"})
	if err != nil {
		return fmt.Errorf("image request: %w", err)
	}
	if code != http.StatusForbidden {
		return fmt.Errorf("image request: HTTP %d, want 403", code)
	}
	fmt.Println("ok image request to the isolated host refused with 403")

	// 3. The session: offer, answer, video.
	return session(ctx, hc, c, u, ticket)
}

func httpClient(c config) (*http.Client, error) {
	pem, err := os.ReadFile(c.caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("no certificate in -ca")
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if c.connect != "" {
				addr = c.connect
			}
			return d.DialContext(ctx, network, addr)
		},
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

var ticketRE = regexp.MustCompile(`<meta name="opensase-ticket" content="([^"]+)">`)

func viewer(ctx context.Context, hc *http.Client, target string) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Dest", "document")
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("viewer: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("viewer: HTTP %d", resp.StatusCode)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		return "", fmt.Errorf("viewer: Content-Security-Policy %q", csp)
	}
	if csd := resp.Header.Get("Clear-Site-Data"); !strings.Contains(csd, `"storage"`) {
		return "", fmt.Errorf("viewer: Clear-Site-Data %q", csd)
	}
	m := ticketRE.FindSubmatch(body)
	if m == nil {
		return "", errors.New("viewer: no ticket in the page (not the viewer?)")
	}
	fmt.Println("ok navigation answered with the viewer (CSP, Clear-Site-Data, ticket)")
	return string(m[1]), nil
}

func get(ctx context.Context, hc *http.Client, target string, hdr map[string]string) (int, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func post(ctx context.Context, hc *http.Client, target string, body any) (*http.Response, error) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	return hc.Do(req)
}

func session(ctx context.Context, hc *http.Client, c config, u *url.URL, ticket string) error {
	var se webrtc.SettingEngine
	if c.iface != "" {
		se.SetInterfaceFilter(func(name string) bool { return name == c.iface })
	}
	se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4, webrtc.NetworkTypeUDP6})
	api := webrtc.NewAPI(webrtc.WithSettingEngine(se))
	pc, err := api.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		return err
	}
	defer func() { _ = pc.Close() }()
	if _, err := pc.AddTransceiverFromKind(webrtc.RTPCodecTypeVideo, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionRecvonly}); err != nil {
		return err
	}
	dc, err := pc.CreateDataChannel("input", nil)
	if err != nil {
		return err
	}
	var frames, keyframes atomic.Int64
	enough := make(chan struct{})
	pc.OnTrack(func(tr *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		sb := samplebuilder.New(128, &codecs.VP8Packet{}, tr.Codec().ClockRate)
		for {
			p, _, err := tr.ReadRTP()
			if err != nil {
				return
			}
			sb.Push(p)
			for s := sb.Pop(); s != nil; s = sb.Pop() {
				if len(s.Data) < 3 {
					continue
				}
				if s.Data[0]&1 == 0 { // VP8 keyframe
					keyframes.Add(1)
				}
				if keyframes.Load() > 0 && frames.Add(1) == int64(c.frames) {
					close(enough)
				}
			}
		}
	})
	offer, err := pc.CreateOffer(nil)
	if err != nil {
		return err
	}
	gathered := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(offer); err != nil {
		return err
	}
	select {
	case <-gathered:
	case <-ctx.Done():
		return errors.New("ICE gathering timed out")
	}
	base := u.Scheme + "://" + u.Host + "/.opensase/isolate/"
	resp, err := post(ctx, hc, base+"session", map[string]any{"ticket": ticket, "offer": pc.LocalDescription().SDP, "width": 1280, "height": 720})
	if err != nil {
		return fmt.Errorf("session: %w", err)
	}
	var sr struct{ Session, Answer string }
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&sr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || err != nil || sr.Answer == "" {
		return fmt.Errorf("session: HTTP %d (decode error: %v)", resp.StatusCode, err) //nolint:errorlint // reported, not wrapped
	}
	fmt.Println("ok session started:", sr.Session)
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: sr.Answer}); err != nil {
		return err
	}
	// Input keeps the session alive, as a user moving the mouse would.
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for i := 0; ; i++ {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_ = dc.SendText(fmt.Sprintf(`{"t":"move","x":%.2f,"y":0.5}`, float64(i%10)/10))
			}
		}
	}()
	select {
	case <-enough:
		fmt.Printf("ok %d video frames decoded (%d keyframes), ICE %s\n", frames.Load(), keyframes.Load(), pc.ICEConnectionState())
	case <-ctx.Done():
		return fmt.Errorf("video: %d frames (%d keyframes), ICE %s", frames.Load(), keyframes.Load(), pc.ICEConnectionState())
	}
	if c.safeCopy {
		if err := safeCopy(ctx, hc, base, sr.Session); err != nil {
			return fmt.Errorf("safe copy: %w", err)
		}
	}
	if c.end {
		resp, err := post(ctx, hc, base+"end", map[string]string{"session": sr.Session})
		if err != nil {
			return fmt.Errorf("end: %w", err)
		}
		_ = resp.Body.Close()
		fmt.Println("ok session ended by the viewer:", sr.Session)
	}
	fmt.Println("SESSION", sr.Session)
	return nil
}

// safeCopy does what the viewer's file bar does: it waits for a file, asks for a copy of it and
// fetches the copy with its ticket, which must work only once.
func safeCopy(ctx context.Context, hc *http.Client, base, session string) error {
	var seen uint64
	for asked := false; ; {
		var list struct {
			Version uint64
			Files   []struct{ ID, Name, Host, State, Reason, Ticket string }
		}
		resp, err := post(ctx, hc, base+"files", map[string]any{"session": session, "seen": seen})
		if err != nil {
			return err
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&list)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || err != nil {
			return fmt.Errorf("list: HTTP %d (decode error: %v)", resp.StatusCode, err) //nolint:errorlint // reported, not wrapped
		}
		seen = list.Version
		if len(list.Files) == 0 {
			continue
		}
		switch f := list.Files[0]; f.State {
		case "offered":
			if asked {
				return errors.New("offered again")
			}
			asked = true
			fmt.Printf("ok file offered: %q from %s\n", f.Name, f.Host)
			resp, err := post(ctx, hc, base+"files/copy", map[string]string{"session": session, "file": f.ID})
			if err != nil {
				return err
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusAccepted {
				return fmt.Errorf("copy: HTTP %d", resp.StatusCode)
			}
		case "refused":
			return fmt.Errorf("refused: %s", f.Reason)
		case "ready":
			take := map[string]string{"session": session, "ticket": f.Ticket}
			resp, err := post(ctx, hc, base+"files/take", take)
			if err != nil {
				return err
			}
			pdf, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK {
				return fmt.Errorf("take: HTTP %d %v", resp.StatusCode, err) //nolint:errorlint // reported, not wrapped
			}
			if !bytes.HasPrefix(pdf, []byte("%PDF-")) || !bytes.Contains(pdf, []byte("/DCTDecode")) || bytes.Contains(pdf, []byte("JavaScript")) {
				return fmt.Errorf("not a rebuilt PDF (%d bytes)", len(pdf))
			}
			fmt.Printf("ok safe copy received: %d bytes, pictures only\n", len(pdf))
			if resp, err = post(ctx, hc, base+"files/take", take); err != nil {
				return err
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				return fmt.Errorf("ticket used twice: HTTP %d", resp.StatusCode)
			}
			fmt.Println("ok the ticket works once")
			return nil
		}
	}
}
