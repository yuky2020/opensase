// Package tuninject wraps a tun.Device so that a program can add its own packets to the ones
// WireGuard reads, and take packets out of the ones it writes (ADR-0060, site exits).
package tuninject

import (
	"errors"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	headroom  = 16    // for the Linux TUN virtio header
	maxPacket = 65535 // largest IP packet
	queueLen  = 2048
)

// Device is a tun.Device with injected packets. Send adds a packet to what Read returns.
type Device struct {
	tun.Device
	tap    func(pkt []byte) bool
	queue  chan []byte
	pumpCh chan *batch
	ack    chan struct{}
	closed chan struct{}
	once   sync.Once
}

type batch struct {
	bufs  [][]byte
	sizes []int
	n     int
	err   error
}

// New wraps inner. tap, if not nil, sees every packet passed to Write and returns true to
// consume it; it must not keep the slice.
func New(inner tun.Device, tap func(pkt []byte) bool) *Device {
	d := &Device{
		Device: inner,
		tap:    tap,
		queue:  make(chan []byte, queueLen),
		pumpCh: make(chan *batch),
		ack:    make(chan struct{}),
		closed: make(chan struct{}),
	}
	go d.pump()
	return d
}

// Send queues pkt, which the caller must not change afterwards. It never blocks: a full queue
// drops the packet and returns false.
func (d *Device) Send(pkt []byte) bool {
	select {
	case d.queue <- pkt:
		return true
	default:
		return false
	}
}

// pump reads the inner device so that Read can also deliver queued packets promptly.
func (d *Device) pump() {
	bs := max(d.BatchSize(), 1)
	b := &batch{bufs: make([][]byte, bs), sizes: make([]int, bs)}
	for i := range b.bufs {
		b.bufs[i] = make([]byte, headroom+maxPacket)
	}
	for {
		b.n, b.err = d.Device.Read(b.bufs, b.sizes, headroom)
		select {
		case d.pumpCh <- b:
		case <-d.closed:
			return
		}
		select {
		case <-d.ack:
		case <-d.closed:
			return
		}
		if errors.Is(b.err, os.ErrClosed) {
			return
		}
	}
}

// Read implements tun.Device.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt := <-d.queue:
		n := 0
		for {
			sizes[n] = copy(bufs[n][offset:], pkt) //nolint:gosec // G602: tun.Device.Read caller provides len(sizes) >= len(bufs)
			n++
			if n == len(bufs) {
				return n, nil
			}
			select {
			case pkt = <-d.queue:
			default:
				return n, nil
			}
		}
	case b := <-d.pumpCh:
		n := min(b.n, len(bufs))
		for i := range n {
			sizes[i] = copy(bufs[i][offset:], b.bufs[i][headroom:headroom+b.sizes[i]]) //nolint:gosec // G602: see above
		}
		err := b.err
		select {
		case d.ack <- struct{}{}:
		case <-d.closed:
		}
		return n, err
	case <-d.closed:
		return 0, os.ErrClosed
	}
}

// Write implements tun.Device.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	if d.tap == nil {
		return d.Device.Write(bufs, offset)
	}
	keep := make([][]byte, 0, len(bufs))
	for _, b := range bufs {
		if !d.tap(b[offset:]) {
			keep = append(keep, b)
		}
	}
	if len(keep) > 0 {
		if _, err := d.Device.Write(keep, offset); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

// Close implements tun.Device.
func (d *Device) Close() error {
	d.once.Do(func() { close(d.closed) })
	return d.Device.Close()
}
