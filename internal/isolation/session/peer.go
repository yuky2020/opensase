package session

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/logging"
	"github.com/pion/webrtc/v4"

	"github.com/yuky2020/opensase/internal/udpframe"
)

// Media path (ADR-0059). The session has no network: its WebRTC traffic is udpframe datagrams
// on the agent's media stream, which the Edge relays to and from one UDP port on its tunnel
// address. That address is the only ICE candidate the session announces: ICE-lite, no STUN,
// no TURN, no other host candidates.

// maxDatagram is the largest datagram on the media stream.
const maxDatagram = 1500

// framedPacketConn is a net.PacketConn over a stream of udpframe datagrams. Every datagram
// comes from, and goes to, the one peer behind the Edge relay; local is the relay's address,
// so the ICE candidate is the relay port.
type framedPacketConn struct {
	rw     io.ReadWriteCloser
	local  net.Addr
	remote net.Addr
	wmu    sync.Mutex
	once   sync.Once
	closed chan struct{}
}

func newFramedPacketConn(rw io.ReadWriteCloser, local netip.AddrPort) *framedPacketConn {
	// The relay does not say where datagrams come from: a fixed documentation address
	// stands for the viewer (RFC 5737).
	return &framedPacketConn{rw: rw, local: net.UDPAddrFromAddrPort(local),
		remote: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 9}, closed: make(chan struct{})}
}

func (c *framedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := udpframe.ReadDatagram(c.rw, p)
	if err != nil {
		return 0, nil, err
	}
	return n, c.remote, nil
}

func (c *framedPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if len(p) > maxDatagram {
		return 0, errors.New("datagram too large")
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := udpframe.WriteDatagram(c.rw, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *framedPacketConn) Close() error {
	var err error
	c.once.Do(func() {
		close(c.closed)
		err = c.rw.Close()
	})
	return err
}

func (c *framedPacketConn) LocalAddr() net.Addr              { return c.local }
func (c *framedPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *framedPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *framedPacketConn) SetWriteDeadline(time.Time) error { return nil }

// PeerConfig configures the session's WebRTC peer.
type PeerConfig struct {
	// Candidate is the Edge relay's "ip:port": the only candidate announced.
	Candidate string
	// Media is the agent's media stream.
	Media io.ReadWriteCloser
}

// Peer is the session's WebRTC peer: one VP8 track to the viewer, input on the viewer's
// "input" DataChannel.
type Peer struct {
	PC    *webrtc.PeerConnection
	Video *webrtc.TrackLocalStaticRTP
	// Sender carries the viewer's RTCP for the video (picture loss, bandwidth estimates).
	Sender *webrtc.RTPSender
	pc     *framedPacketConn
	mux    *ice.UDPMuxDefault
}

// NewPeer builds the peer. Call Answer with the viewer's offer.
func NewPeer(cfg PeerConfig) (*Peer, error) {
	cand, err := netip.ParseAddrPort(cfg.Candidate)
	if err != nil || !cand.Addr().IsValid() || cand.Port() == 0 {
		return nil, fmt.Errorf("session: candidate %q: want ip:port", cfg.Candidate)
	}
	cand = netip.AddrPortFrom(cand.Addr().Unmap(), cand.Port())
	pconn := newFramedPacketConn(cfg.Media, cand)
	lf := logging.NewDefaultLoggerFactory()
	lf.DefaultLogLevel = logging.LogLevelError
	mux := ice.NewUDPMuxDefault(ice.UDPMuxParams{UDPConn: pconn, Logger: lf.NewLogger("ice")})
	se := webrtc.SettingEngine{LoggerFactory: lf}
	se.SetLite(true)
	se.SetICEUDPMux(mux)
	se.SetIncludeLoopbackCandidate(true) // the relay address is what it is; there is no other
	nt := webrtc.NetworkTypeUDP4
	if cand.Addr().Is6() {
		nt = webrtc.NetworkTypeUDP6
	}
	se.SetNetworkTypes([]webrtc.NetworkType{nt})
	se.SetICETimeouts(10*time.Second, 20*time.Second, 2*time.Second)
	me := &webrtc.MediaEngine{}
	if err := me.RegisterCodec(webrtc.RTPCodecParameters{
		RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000},
		PayloadType:        96,
	}, webrtc.RTPCodecTypeVideo); err != nil {
		_ = mux.Close()
		return nil, err
	}
	api := webrtc.NewAPI(webrtc.WithSettingEngine(se), webrtc.WithMediaEngine(me))
	pc, err := api.NewPeerConnection(webrtc.Configuration{}) // no ICE servers: no STUN, no TURN
	if err != nil {
		_ = mux.Close()
		return nil, err
	}
	video, err := webrtc.NewTrackLocalStaticRTP(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: vp8ClockRate}, "screen", "opensase")
	if err != nil {
		_ = pc.Close()
		_ = mux.Close()
		return nil, err
	}
	sender, err := pc.AddTrack(video)
	if err != nil {
		_ = pc.Close()
		_ = mux.Close()
		return nil, err
	}
	return &Peer{PC: pc, Video: video, Sender: sender, pc: pconn, mux: mux}, nil
}

// Answer applies the viewer's offer and returns the complete answer (non-trickle).
func (p *Peer) Answer(offer string) (string, error) {
	if err := p.PC.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offer}); err != nil {
		return "", err
	}
	ans, err := p.PC.CreateAnswer(nil)
	if err != nil {
		return "", err
	}
	done := webrtc.GatheringCompletePromise(p.PC)
	if err := p.PC.SetLocalDescription(ans); err != nil {
		return "", err
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		return "", errors.New("session: ICE gathering did not complete")
	}
	return p.PC.LocalDescription().SDP, nil
}

// Close ends the peer and the media stream.
func (p *Peer) Close() error {
	err := p.PC.Close()
	_ = p.mux.Close()
	_ = p.pc.Close()
	return err
}
