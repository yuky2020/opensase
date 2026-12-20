package session

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"

	"github.com/yuky2020/opensase/internal/udpframe"
)

// fakeRelay is the Edge's media relay: one UDP port; datagrams from the viewer go to the
// session's media stream, datagrams from the session go back to the viewer's last address.
func fakeRelay(t *testing.T) (netip.AddrPort, net.Conn) {
	t.Helper()
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	node, edge := net.Pipe()
	t.Cleanup(func() { _ = uc.Close(); _ = edge.Close(); _ = node.Close() })
	last := make(chan net.Addr, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := uc.ReadFrom(buf)
			if err != nil {
				return
			}
			select {
			case <-last:
			default:
			}
			last <- from
			if udpframe.WriteDatagram(edge, buf[:n]) != nil {
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		var to net.Addr
		for {
			n, err := udpframe.ReadDatagram(edge, buf)
			if err != nil {
				return
			}
			select {
			case to = <-last:
				last <- to
			default:
			}
			if to != nil {
				_, _ = uc.WriteTo(buf[:n], to)
			}
		}
	}()
	return uc.LocalAddr().(*net.UDPAddr).AddrPort(), node
}

func TestPeerOneCandidateAndMedia(t *testing.T) {
	relay, media := fakeRelay(t)
	p, err := NewPeer(PeerConfig{Candidate: relay.String(), Media: media})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	got := make(chan string, 1)
	p.PC.OnDataChannel(func(dc *webrtc.DataChannel) {
		dc.OnMessage(func(m webrtc.DataChannelMessage) { got <- dc.Label() + ":" + string(m.Data) })
	})

	// The viewer: a browser-like offerer with a recvonly video and the input channel.
	se := webrtc.SettingEngine{}
	se.SetIncludeLoopbackCandidate(true)
	se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	viewer, err := webrtc.NewAPI(webrtc.WithSettingEngine(se)).NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	defer viewer.Close()
	if _, err := viewer.AddTransceiverFromKind(webrtc.RTPCodecTypeVideo, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionRecvonly}); err != nil {
		t.Fatal(err)
	}
	dc, err := viewer.CreateDataChannel("input", nil)
	if err != nil {
		t.Fatal(err)
	}
	frames := make(chan uint32, 256) // RTP timestamps received
	viewer.OnTrack(func(tr *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		if tr.Codec().MimeType != webrtc.MimeTypeVP8 {
			t.Errorf("codec %s", tr.Codec().MimeType)
		}
		for {
			pkt, _, err := tr.ReadRTP()
			if err != nil {
				return
			}
			select {
			case frames <- pkt.Timestamp:
			default:
			}
		}
	})
	offer, err := viewer.CreateOffer(nil)
	if err != nil {
		t.Fatal(err)
	}
	gathered := webrtc.GatheringCompletePromise(viewer)
	if err := viewer.SetLocalDescription(offer); err != nil {
		t.Fatal(err)
	}
	<-gathered

	answer, err := p.Answer(viewer.LocalDescription().SDP)
	if err != nil {
		t.Fatal(err)
	}
	// Exactly one candidate, the relay's, host type; ICE-lite; no other address.
	var cands []string
	for _, line := range strings.Split(answer, "\r\n") {
		if strings.HasPrefix(line, "a=candidate:") {
			cands = append(cands, line)
		}
	}
	// One address (pion lists it for the RTP and RTCP components, multiplexed on one port).
	want := " " + relay.Addr().String() + " " + itoa(relay.Port()) + " typ host "
	if len(cands) == 0 {
		t.Fatal("no candidate")
	}
	for _, c := range cands {
		if !strings.Contains(c, want) {
			t.Fatalf("candidate %q, want only %s", c, relay)
		}
	}
	if !strings.Contains(answer, "a=ice-lite") {
		t.Fatal("answer is not ICE-lite")
	}
	if err := viewer.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer}); err != nil {
		t.Fatal(err)
	}

	opened := make(chan struct{})
	dc.OnOpen(func() { close(opened) })
	select {
	case <-opened:
	case <-time.After(15 * time.Second):
		t.Fatalf("data channel did not open (ICE %s)", viewer.ICEConnectionState())
	}
	if err := dc.SendText(`{"t":"move","x":0.5,"y":0.5}`); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-got:
		if m != `input:{"t":"move","x":0.5,"y":0.5}` {
			t.Fatalf("message %q", m)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("input did not arrive")
	}
	// A few frames: the viewer receives RTP on the VP8 track.
	vw := NewVideoWriter(p.Video)
	frame := []byte{0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a, 0, 0, 0, 0}
	at := time.Unix(1_800_000_000, 0)
	deadline := time.After(10 * time.Second)
wait:
	for {
		_ = vw.Write(frame, at)
		at = at.Add(40 * time.Millisecond)
		select {
		case <-frames:
			break wait
		case <-deadline:
			t.Fatal("no video reached the viewer")
		case <-time.After(30 * time.Millisecond):
		}
	}
	// RTP timestamps follow capture time: a second without frames is 90000 ticks.
	time.Sleep(100 * time.Millisecond)
	for len(frames) > 0 {
		<-frames
	}
	_ = vw.Write(frame, at)
	_ = vw.Write(frame, at.Add(time.Second))
	var ts [2]uint32
	for i := range ts {
		select {
		case ts[i] = <-frames:
		case <-time.After(5 * time.Second):
			t.Fatal("frame lost")
		}
	}
	if d := ts[1] - ts[0]; d != 90000 {
		t.Fatalf("timestamp step %d, want 90000", d)
	}
}

func itoa(p uint16) string {
	var b [5]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + p%10)
		p /= 10
		if p == 0 {
			return string(b[i:])
		}
	}
}

func TestNewPeerRefusesBadCandidate(t *testing.T) {
	for _, c := range []string{"", "example.com:4000", "100.64.0.1", "100.64.0.1:0"} {
		a, b := net.Pipe()
		if _, err := NewPeer(PeerConfig{Candidate: c, Media: a}); err == nil {
			t.Errorf("candidate %q accepted", c)
		}
		_ = a.Close()
		_ = b.Close()
	}
}
