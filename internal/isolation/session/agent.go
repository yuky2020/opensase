package session

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// DefaultSocket is where the node agent's socket is mounted in the container.
const DefaultSocket = "/run/opensase/agent.sock"

// Signal is the agent's signal request: the page to open and the viewer's offer.
type Signal struct {
	URL       string `json:"url"`
	Offer     string `json:"offer"`
	Candidate string `json:"candidate"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
}

const maxSignal = 256 << 10

// Agent is the helper's side of the agent socket: one connection per stream.
type Agent struct {
	Socket string

	mu     sync.Mutex
	events net.Conn
	last   time.Time // last input heartbeat sent
}

// open connects one stream of kind (and target for proxy streams).
func (a *Agent) open(ctx context.Context, kind, target string) (net.Conn, *bufio.Reader, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", a.Socket)
	if err != nil {
		return nil, nil, err
	}
	h, _ := json.Marshal(struct {
		Kind   string `json:"kind"`
		Target string `json:"target,omitempty"`
	}{kind, target})
	if _, err := c.Write(append(h, '\n')); err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	return c, bufio.NewReader(c), nil
}

// Signal waits for the agent's signal request; reply sends the answer on the same stream.
func (a *Agent) Signal(ctx context.Context) (Signal, func(answer string) error, error) {
	c, br, err := a.open(ctx, "signal", "")
	if err != nil {
		return Signal{}, nil, err
	}
	var s Signal
	line, err := readBounded(br, maxSignal)
	if err == nil {
		err = json.Unmarshal(line, &s)
	}
	if err != nil {
		_ = c.Close()
		return Signal{}, nil, fmt.Errorf("signal: %w", err)
	}
	reply := func(answer string) error {
		defer c.Close()
		b, _ := json.Marshal(struct {
			Answer string `json:"answer"`
		}{answer})
		_, err := c.Write(append(b, '\n'))
		return err
	}
	return s, reply, nil
}

// Media opens the media stream.
func (a *Agent) Media(ctx context.Context) (net.Conn, error) {
	c, _, err := a.open(ctx, "media", "")
	return c, err
}

// Proxy opens one proxy stream to target.
func (a *Agent) Proxy(ctx context.Context, target string) (net.Conn, error) {
	c, _, err := a.open(ctx, "proxy", target)
	return c, err
}

// eventConn opens the event stream once.
func (a *Agent) eventConn(ctx context.Context) (net.Conn, error) {
	if a.events != nil {
		return a.events, nil
	}
	c, _, err := a.open(ctx, "event", "")
	if err != nil {
		return nil, err
	}
	a.events = c
	return c, nil
}

// heartbeatEvery is the most often an input heartbeat is sent.
const heartbeatEvery = 15 * time.Second

// Input reports viewer input to the agent (rate limited), which keeps the session alive.
func (a *Agent) Input(ctx context.Context, now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if now.Sub(a.last) < heartbeatEvery {
		return nil
	}
	c, err := a.eventConn(ctx)
	if err != nil {
		return err
	}
	a.last = now
	_, err = c.Write([]byte(`{"input":true}` + "\n"))
	return err
}

// Ended tells the agent the session is over: "viewer-closed" or "error".
func (a *Agent) Ended(ctx context.Context, reason string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.eventConn(ctx)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(struct {
		Ended string `json:"ended"`
	}{reason})
	_, err = c.Write(append(b, '\n'))
	return err
}

func readBounded(br *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > limit {
			return nil, errors.New("line too long")
		}
		if err == nil {
			return buf, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}
