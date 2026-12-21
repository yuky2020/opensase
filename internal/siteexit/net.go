package siteexit

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	nicID    = 1
	outQueue = 2048
	// tcpBufMax bounds the send and the receive buffer of one connection.
	tcpBufMax = 4 << 20
)

// Net is a userspace TCP/IP stack without a kernel interface. It accepts packets to any
// address and may send from any address; its user decides which.
type Net struct {
	st   *stack.Stack
	ep   *channel.Endpoint
	wake wakeup
	stop chan struct{}
	done chan struct{}
}

// NewNet starts a stack that passes every packet it sends to out, one at a time.
func NewNet(mtu int, out func(pkt []byte)) (*Net, error) {
	n := &Net{
		st: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		}),
		ep:   channel.New(outQueue, uint32(mtu), ""), //nolint:gosec // G115: a small positive MTU
		wake: make(wakeup, 1),
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	n.ep.AddNotify(n.wake)
	if err := n.configure(); err != nil {
		n.st.Close()
		return nil, err
	}
	go n.send(out)
	return n, nil
}

// wakeup is signalled when the stack queued a packet.
type wakeup chan struct{}

// WriteNotify implements channel.Notification.
func (w wakeup) WriteNotify() {
	select {
	case w <- struct{}{}:
	default:
	}
}

// send passes the packets that the stack queues to out until Close.
func (n *Net) send(out func(pkt []byte)) {
	defer close(n.done)
	for {
		select {
		case <-n.stop:
			return
		case <-n.wake:
		}
		for p := n.ep.Read(); p != nil; p = n.ep.Read() {
			v := p.ToView()
			p.DecRef()
			out(append([]byte(nil), v.AsSlice()...))
			v.Release()
		}
	}
}

func (n *Net) configure() error {
	sack := tcpip.TCPSACKEnabled(true)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultReceiveBufferSize, Max: tcpBufMax}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultSendBufferSize, Max: tcpBufMax}
	for _, o := range []tcpip.SettableTransportProtocolOption{&sack, &rcv, &snd} {
		if err := n.st.SetTransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			return fmt.Errorf("siteexit: tcp option %T: %s", o, err)
		}
	}
	if err := n.st.CreateNIC(nicID, n.ep); err != nil {
		return fmt.Errorf("siteexit: interface: %s", err)
	}
	if err := n.st.SetPromiscuousMode(nicID, true); err != nil {
		return fmt.Errorf("siteexit: promiscuous mode: %s", err)
	}
	if err := n.st.SetSpoofing(nicID, true); err != nil {
		return fmt.Errorf("siteexit: any source address: %s", err)
	}
	n.st.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	return nil
}

// Inject delivers a received IP packet to the stack.
func (n *Net) Inject(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	proto := header.IPv4ProtocolNumber
	if pkt[0]>>4 == 6 {
		proto = header.IPv6ProtocolNumber
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
	n.ep.InjectInbound(proto, p)
	p.DecRef()
}

// Dial opens a TCP or UDP ("tcp", "udp") connection from local to remote, of one family.
func (n *Net) Dial(ctx context.Context, network string, local, remote netip.AddrPort) (net.Conn, error) {
	proto := ipv4.ProtocolNumber
	if remote.Addr().Is6() {
		proto = ipv6.ProtocolNumber
	}
	l, r := fullAddr(local), fullAddr(remote)
	if network == "udp" {
		c, err := gonet.DialUDP(n.st, &l, &r, proto)
		if err != nil {
			return nil, err // not a typed nil in the interface
		}
		return c, nil
	}
	c, err := gonet.DialTCPWithBind(ctx, n.st, l, r, proto)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Close stops the stack and ends its connections.
func (n *Net) Close() {
	close(n.stop)
	<-n.done
	n.st.Close()
	n.ep.Close()
}

func fullAddr(a netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(a.Addr().AsSlice()), Port: a.Port()}
}

func addrPort(a tcpip.Address, port uint16) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return netip.AddrPortFrom(ip, port)
}
