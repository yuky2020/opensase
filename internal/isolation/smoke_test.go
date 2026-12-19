//go:build isolationsmoke

package isolation

// Smoke test of the session image (ADR-0059, deploy/isolation/smoke.sh): one container with
// the node's runtime arguments and a fake agent on its socket. Needs Docker and the image in
// OPENSASE_SESSION_IMAGE (default opensase/isolation-session:dev).

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pion/rtcp"
	"github.com/pion/rtp/codecs"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media/samplebuilder"

	"github.com/yuky2020/opensase/internal/udpframe"
)

const smokePage = `<!doctype html><html><body style="margin:0;background:linear-gradient(90deg,red,blue)">
<h1 style="font-size:96px;color:white">OpenSASE isolation smoke</h1><input id="q" autofocus></body></html>`

// smokeAgent is the agent's side of the session socket for the smoke test.
type smokeAgent struct {
	t       *testing.T
	sig     signalRequest
	answer  chan string
	relay   *net.UDPConn
	events  chan event
	targets chan string
}

func (a *smokeAgent) stream(_ context.Context, h streamHeader, c net.Conn) {
	bc := c.(*bufferedConn)
	switch h.Kind {
	case kindSignal:
		b, _ := json.Marshal(a.sig)
		_, _ = c.Write(append(b, '\n'))
		var r signalReply
		if err := readLine(bc.r, maxSignalLine, &r); err == nil {
			a.answer <- r.Answer
		}
	case kindMedia:
		// The Edge relay: one UDP port; the viewer's last address gets the node's datagrams.
		var last net.Addr
		lastCh := make(chan net.Addr, 1)
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := a.relay.ReadFrom(buf)
				if err != nil {
					return
				}
				select {
				case lastCh <- from:
				default:
				}
				if udpframe.WriteDatagram(c, buf[:n]) != nil {
					return
				}
			}
		}()
		buf := make([]byte, 2048)
		for {
			n, err := udpframe.ReadDatagram(bc, buf)
			if err != nil {
				return
			}
			select {
			case last = <-lastCh:
			default:
			}
			if last != nil {
				_, _ = a.relay.WriteTo(buf[:n], last)
			}
		}
	case kindProxy:
		a.targets <- h.Target
		if !strings.HasSuffix(h.Target, ":80") {
			return // no TLS origin in the smoke test
		}
		br := bufio.NewReader(bc)
		for {
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, req.Body)
			_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n%s", len(smokePage), smokePage)
		}
	case kindEvent:
		for {
			var ev event
			if readLine(bc.r, maxEventLine, &ev) != nil {
				return
			}
			a.events <- ev
		}
	}
}

// writeIVF writes one VP8 frame as an IVF file (for ffmpeg).
func writeIVF(path string, frame []byte, w, h int) error {
	f, err := os.Create(path) //nolint:gosec // G304: test output path from the environment
	if err != nil {
		return err
	}
	defer f.Close()
	hdr := make([]byte, 32)
	copy(hdr, "DKIF")
	binary.LittleEndian.PutUint16(hdr[6:], 32)
	copy(hdr[8:], "VP80")
	binary.LittleEndian.PutUint16(hdr[12:], uint16(w))
	binary.LittleEndian.PutUint16(hdr[14:], uint16(h))
	binary.LittleEndian.PutUint32(hdr[16:], 30)
	binary.LittleEndian.PutUint32(hdr[20:], 1)
	binary.LittleEndian.PutUint32(hdr[24:], 1)
	fh := make([]byte, 12)
	binary.LittleEndian.PutUint32(fh, uint32(len(frame)))
	for _, b := range [][]byte{hdr, fh, frame} {
		if _, err := f.Write(b); err != nil {
			return err
		}
	}
	return nil
}

func TestSessionImageSmoke(t *testing.T) {
	image := os.Getenv("OPENSASE_SESSION_IMAGE")
	if image == "" {
		image = "opensase/isolation-session:dev"
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed")
	}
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

	// The viewer: like viewer.js, recvonly video plus the input channel.
	viewer, err := webrtc.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	defer viewer.Close()
	_, _ = viewer.AddTransceiverFromKind(webrtc.RTPCodecTypeVideo, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionRecvonly})
	dc, _ := viewer.CreateDataChannel("input", nil)
	keyframe := make(chan []byte, 1)
	ssrc := make(chan webrtc.SSRC, 1)
	viewer.OnTrack(func(tr *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		ssrc <- tr.SSRC()
		sb := samplebuilder.New(64, &codecs.VP8Packet{}, tr.Codec().ClockRate)
		for {
			p, _, err := tr.ReadRTP()
			if err != nil {
				return
			}
			sb.Push(p)
			for s := sb.Pop(); s != nil; s = sb.Pop() {
				if len(s.Data) > 10 && s.Data[0]&1 == 0 && s.Data[3] == 0x9d && s.Data[4] == 0x01 && s.Data[5] == 0x2a {
					select {
					case keyframe <- s.Data:
					default:
					}
				}
			}
		}
	})
	offer, _ := viewer.CreateOffer(nil)
	gathered := webrtc.GatheringCompletePromise(viewer)
	_ = viewer.SetLocalDescription(offer)
	<-gathered

	ag := &smokeAgent{t: t, answer: make(chan string, 1), relay: relay, events: make(chan event, 16), targets: make(chan string, 64),
		sig: signalRequest{URL: "http://origin.test/", Offer: viewer.LocalDescription().SDP, Candidate: relay.LocalAddr().String(), Width: 1280, Height: 720}}
	go sock.serve(context.Background(), ag)

	rt, _ := NewCLIRuntime("docker")
	// The node's own arguments, without --rm so a failure leaves the log to read.
	args, err := runArgs(SessionSpec{ID: id, SocketDir: sock.dir, Image: image, Seccomp: seccomp, Width: 1280, Height: 720})
	if err != nil {
		t.Fatal(err)
	}
	if args[1] != "--rm" {
		t.Fatalf("run args %v", args)
	}
	args = append(args[:1:1], args[2:]...)
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v %s", err, out)
	}
	name := containerPrefix + id
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Logf("container log:\n%s", out)
		}
		_ = rt.Stop(context.Background(), id)
	})

	var answer string
	select {
	case answer = <-ag.answer:
	case <-time.After(60 * time.Second):
		t.Fatal("no answer from the session")
	}
	if err := viewer.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer}); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-keyframe:
		t.Logf("decoded VP8 keyframe: %d bytes", len(f))
	case <-time.After(60 * time.Second):
		t.Fatalf("no VP8 keyframe (ICE %s)", viewer.ICEConnectionState())
	}
	// The page was fetched through a proxy stream; nothing else is asked for.
	var others []string
	timeout := time.After(30 * time.Second)
wait:
	for {
		select {
		case tg := <-ag.targets:
			if tg == "origin.test:80" {
				break wait
			}
			others = append(others, tg)
		case <-timeout:
			t.Fatalf("the page was not fetched through the proxy (other targets %v)", others)
		}
	}
	if len(others) > 0 {
		t.Logf("other proxy targets before the page: %v", others)
	}
	// A keyframe of the loaded page (picture loss asks for one), saved for a look when
	// OPENSASE_SMOKE_FRAME names an IVF file.
	time.Sleep(2 * time.Second)
	select {
	case <-keyframe:
	default:
	}
	_ = viewer.WriteRTCP([]rtcp.Packet{&rtcp.PictureLossIndication{MediaSSRC: uint32(<-ssrc)}})
	select {
	case f := <-keyframe:
		if path := os.Getenv("OPENSASE_SMOKE_FRAME"); path != "" {
			if err := writeIVF(path, f, 1280, 720); err != nil {
				t.Fatal(err)
			}
			t.Logf("page keyframe saved to %s (%d bytes)", path, len(f))
		}
	case <-time.After(20 * time.Second):
		t.Fatal("no keyframe after picture loss")
	}
	// Input reaches the session and keeps it alive.
	_ = dc.SendText(`{"t":"key","d":true,"k":"a"}`)
	_ = dc.SendText(`{"t":"key","d":false,"k":"a"}`)
	select {
	case ev := <-ag.events:
		if !ev.Input {
			t.Fatalf("event %+v", ev)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("no input heartbeat")
	}

	// Chromium runs with its sandbox: no --no-sandbox, renderers under seccomp in their own
	// user namespace.
	out, err := exec.Command("docker", "exec", name, "sh", "-c",
		`for p in /proc/[0-9]*; do c=$(tr '\0' ' ' < $p/cmdline 2>/dev/null); case "$c" in *chromium*) echo "$(readlink $p/ns/user) $(grep Seccomp: $p/status | tr -d '\t') $c";; esac; done`).CombinedOutput()
	if err != nil {
		t.Fatalf("docker exec: %v %s", err, out)
	}
	procs := string(out)
	if strings.Contains(procs, "--no-sandbox") {
		t.Fatalf("Chromium runs without its sandbox:\n%s", procs)
	}
	var browserNS string
	sandboxed := false
	for _, line := range strings.Split(procs, "\n") {
		if line == "" {
			continue
		}
		ns := strings.Fields(line)[0]
		if !strings.Contains(line, "--type=") {
			browserNS = ns
		}
	}
	for _, line := range strings.Split(procs, "\n") {
		if strings.Contains(line, "--type=renderer") && strings.Contains(line, "Seccomp:2") && !strings.HasPrefix(line, browserNS+" ") {
			sandboxed = true
		}
	}
	if !sandboxed {
		t.Fatalf("no renderer under seccomp in its own user namespace:\n%s", procs)
	}
	t.Log("Chromium sandbox: renderers in a separate user namespace under seccomp")

	// The viewer leaves: the helper reports the end.
	_ = viewer.Close()
	deadline := time.After(40 * time.Second)
	for {
		select {
		case ev := <-ag.events:
			if ev.Ended != "" {
				if ev.Ended != "viewer-closed" {
					t.Fatalf("ended %q", ev.Ended)
				}
				return
			}
		case <-deadline:
			t.Fatal("the session did not report the viewer leaving")
		}
	}
}
