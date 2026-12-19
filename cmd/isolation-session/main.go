//go:build isolationsession

// Command isolation-session runs inside an isolation session container (ADR-0059). It waits
// for the node agent's signal, starts Xvfb and Chromium (its sandbox on, its only network the
// helper's proxy), answers the viewer's WebRTC offer, streams the screen as VP8 and injects
// the viewer's input. It ends when the viewer leaves or Chromium exits.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pion/rtcp"
	"github.com/pion/webrtc/v4"

	"github.com/yuky2020/opensase/internal/isolation/session"
)

const (
	display     = ":1"
	proxyAddr   = "127.0.0.1:3128"
	fps         = 25
	startupWait = 10 * time.Second
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("isolation session failed", "err", err)
		os.Exit(1)
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ag := &session.Agent{Socket: env("OPENSASE_AGENT_SOCKET", session.DefaultSocket)}

	sctx, cancel := context.WithTimeout(ctx, time.Minute)
	sig, reply, err := ag.Signal(sctx)
	cancel()
	if err != nil {
		return err
	}
	p := session.NewEncoderParams(sig.Width, sig.Height, fps)

	ended := make(chan string, 4)
	end := func(reason string) {
		select {
		case ended <- reason:
		default:
		}
	}

	xvfb, err := startXvfb(ctx, p.Width, p.Height)
	if err != nil {
		return err
	}
	defer stopProc(xvfb, nil)

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", proxyAddr)
	if err != nil {
		return err
	}
	proxy := &http.Server{Handler: &session.Proxy{Dial: ag.Proxy}, ReadHeaderTimeout: 30 * time.Second}
	go func() { _ = proxy.Serve(ln) }()
	defer proxy.Close()

	chrome, err := startChromium(ctx, sig.URL, p.Width, p.Height)
	if err != nil {
		return err
	}
	chromeDone := make(chan struct{})
	defer stopProc(chrome, chromeDone)
	go func() {
		_ = chrome.Wait()
		close(chromeDone)
		end("error")
	}()

	mediaConn, err := ag.Media(ctx)
	if err != nil {
		return err
	}
	peer, err := session.NewPeer(session.PeerConfig{Candidate: sig.Candidate, Media: mediaConn})
	if err != nil {
		return err
	}
	defer func() { _ = peer.Close() }()

	inj, err := session.OpenInjector(display)
	if err != nil {
		return err
	}
	defer inj.Close()
	peer.PC.OnDataChannel(func(dc *webrtc.DataChannel) {
		if dc.Label() != "input" {
			_ = dc.Close()
			return
		}
		dc.OnMessage(func(m webrtc.DataChannelMessage) {
			a, ok := session.Parse(m.Data, p.Width, p.Height)
			if !ok || a.Kind == session.Resize {
				return // the screen size is fixed for the session
			}
			inj.Do(a)
			_ = ag.Input(ctx, time.Now())
		})
		dc.OnClose(func() { end("viewer-closed") })
	})
	peer.PC.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
		if s == webrtc.PeerConnectionStateFailed || s == webrtc.PeerConnectionStateClosed {
			end("viewer-closed")
		}
	})

	answer, err := peer.Answer(sig.Offer)
	if err != nil {
		return fmt.Errorf("answer: %w", err)
	}
	if err := reply(answer); err != nil {
		return err
	}
	log.Info("isolation session answered", "width", p.Width, "height", p.Height)

	var forceKey atomic.Bool
	forceKey.Store(true)
	var estimate atomic.Int64
	go readRTCP(peer.Sender, &forceKey, &estimate)

	var wg sync.WaitGroup
	sctx, scancel := context.WithCancel(ctx)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := stream(sctx, peer, p, &forceKey, &estimate); err != nil {
			log.Warn("isolation session: stream ended", "err", err)
			end("error")
		}
	}()

	reason := "error"
	select {
	case <-ctx.Done():
		reason = "error"
	case reason = <-ended:
	}
	scancel()
	wg.Wait()
	_ = ag.Ended(context.Background(), reason)
	log.Info("isolation session ended", "reason", reason)
	return nil
}

// stream captures and encodes the screen at p.FPS until ctx ends.
func stream(ctx context.Context, peer *session.Peer, p session.EncoderParams, forceKey *atomic.Bool, estimate *atomic.Int64) error {
	scr, err := session.OpenScreen(display)
	if err != nil {
		return err
	}
	defer scr.Close()
	enc, err := session.NewEncoder(session.NewEncoderParams(scr.W, scr.H, p.FPS))
	if err != nil {
		return err
	}
	defer enc.Close()
	frame := time.Second / time.Duration(p.FPS)
	t := time.NewTicker(frame)
	defer t.Stop()
	last := int64(0)
	gate := session.NewFrameGate()
	vw := session.NewVideoWriter(peer.Video)
	for {
		var now time.Time
		select {
		case <-ctx.Done():
			return nil
		case now = <-t.C:
		}
		if e := estimate.Load(); e != last {
			enc.SetBitrate(int(e))
			last = e
		}
		y, u, v, err := scr.Grab()
		if err != nil {
			return err
		}
		force := forceKey.Swap(false)
		if !gate.Want(y, u, v, force, now) {
			continue // the screen did not change
		}
		data, _, err := enc.Encode(y, u, v, force)
		if err != nil {
			return err
		}
		if data == nil {
			continue
		}
		if err := vw.Write(data, now); err != nil && !errors.Is(err, net.ErrClosed) {
			return err
		}
	}
}

// readRTCP turns picture loss into a keyframe and REMB into the bitrate estimate (kbit/s).
func readRTCP(s *webrtc.RTPSender, forceKey *atomic.Bool, estimate *atomic.Int64) {
	for {
		pkts, _, err := s.ReadRTCP()
		if err != nil {
			return
		}
		for _, pkt := range pkts {
			switch v := pkt.(type) {
			case *rtcp.PictureLossIndication, *rtcp.FullIntraRequest:
				forceKey.Store(true)
			case *rtcp.ReceiverEstimatedMaximumBitrate:
				estimate.Store(int64(v.Bitrate / 1000))
			}
		}
	}
}

func startXvfb(ctx context.Context, w, h int) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, "Xvfb", display, //nolint:gosec // G204: fixed binary; the size comes from validated integers
		"-screen", "0", strconv.Itoa(w)+"x"+strconv.Itoa(h)+"x24",
		"-nolisten", "tcp", "-nolisten", "local", "-noreset")
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("xvfb: %w", err)
	}
	sock := filepath.Join("/tmp/.X11-unix", "X"+display[1:])
	deadline := time.Now().Add(startupWait)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); err == nil {
			return cmd, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	stopProc(cmd, nil)
	return nil, errors.New("xvfb: display did not come up")
}

// startChromium runs Chromium headed on the display. Its sandbox stays on (no --no-sandbox);
// everything, loopback included, goes through the helper's proxy.
func startChromium(ctx context.Context, url string, w, h int) (*exec.Cmd, error) {
	if url == "" {
		return nil, errors.New("chromium: no URL")
	}
	bin := env("OPENSASE_CHROMIUM", "chromium-browser")
	cmd := exec.CommandContext(ctx, bin, //nolint:gosec // G204: binary from the image's environment; the URL is a single argument after --
		"--kiosk",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-gpu",
		// No GPU process: on musl its seccomp policy kills it (pwritev2), and with the GPU off it
		// only runs software compositing. Renderers keep their sandbox.
		"--in-process-gpu",
		"--disable-dev-shm-usage",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-sync",
		"--password-store=basic",
		"--proxy-server=http://"+proxyAddr,
		"--proxy-bypass-list=<-loopback>",
		"--user-data-dir=/home/chrome/profile",
		"--window-position=0,0",
		"--window-size="+strconv.Itoa(w)+","+strconv.Itoa(h),
		"--",
		url,
	)
	cmd.Env = append(os.Environ(), "DISPLAY="+display)
	cmd.Stdout, cmd.Stderr = nil, nil // its log may hold URLs
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("chromium: %w", err)
	}
	return cmd, nil
}

// stopProc terminates cmd and waits up to 3 s before killing it. done, when
// not nil, is closed by the goroutine that already waits on cmd; otherwise
// stopProc waits itself (a process must be waited on only once).
func stopProc(cmd *exec.Cmd, done <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	if done == nil {
		d := make(chan struct{})
		go func() { _ = cmd.Wait(); close(d) }()
		done = d
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
	}
}
