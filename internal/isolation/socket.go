package isolation

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Socket protocol between the agent and the session helper (ADR-0059). The helper connects to
// /run/opensase/agent.sock once per stream and first writes one JSON line, a streamHeader:
//
//	signal  the agent writes {url,offer,candidate,width,height}, the helper answers {answer}
//	media   udpframe datagrams both ways (the WebRTC media, relayed by the Edge)
//	proxy   a raw byte stream for one CONNECT to target (the browser's egress)
//	event   the helper writes {"input":true} heartbeats and {"ended":reason}
const (
	socketName      = "agent.sock"
	maxHeaderLine   = 1024
	maxSignalLine   = 256 << 10
	headerTimeout   = 5 * time.Second
	maxSocketConns  = 128 // concurrent streams of one session
	socketDirMode   = 0o711
	socketFileMode  = 0o666 // the directory is mounted into this session's container only
	sessionsDirMode = 0o700
	maxSocketPath   = 104 // sun_path is 108 bytes on Linux, 104 on BSDs
)

// Stream kinds.
const (
	kindSignal = "signal"
	kindMedia  = "media"
	kindProxy  = "proxy"
	kindEvent  = "event"
)

type streamHeader struct {
	Kind   string `json:"kind"`
	Target string `json:"target,omitempty"`
}

// signalRequest is what the agent writes on a signal stream; signalReply what it reads back.
type signalRequest struct {
	URL       string `json:"url"` // the page to open; never logged
	Offer     string `json:"offer"`
	Candidate string `json:"candidate"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
}

type signalReply struct {
	Answer string `json:"answer"`
}

// event is one line of an event stream.
type event struct {
	Input bool   `json:"input,omitempty"`
	Ended string `json:"ended,omitempty"`
}

// streamHandler serves the streams of one session. c is closed when it returns.
type streamHandler interface {
	stream(ctx context.Context, h streamHeader, c net.Conn)
}

// sessionSocket is the listening socket of one session.
type sessionSocket struct {
	dir string
	ln  net.Listener
	wg  sync.WaitGroup

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

// listenSession creates dir (removing a leftover one) and listens on dir/agent.sock.
func listenSession(ctx context.Context, dir string) (*sessionSocket, error) {
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, socketDirMode); err != nil { //nolint:gosec // G301: traversable so the container user reaches the socket; the parent is 0700
		return nil, err
	}
	if err := os.Chmod(dir, socketDirMode); err != nil { //nolint:gosec // G302: traversable so the container user reaches the socket; the parent is 0700
		return nil, err
	}
	path := filepath.Join(dir, socketName)
	if len(path) >= maxSocketPath {
		return nil, fmt.Errorf("isolation: socket path %s is longer than %d bytes; use a shorter -state-dir", path, maxSocketPath-1)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, socketFileMode); err != nil { //nolint:gosec // G302: only this session's container mounts the directory
		_ = ln.Close()
		return nil, err
	}
	return &sessionSocket{dir: dir, ln: ln, conns: map[net.Conn]struct{}{}}, nil
}

// serve accepts streams until the socket is closed.
func (s *sessionSocket) serve(ctx context.Context, h streamHandler) {
	sem := make(chan struct{}, maxSocketConns)
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.conns[c] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			defer func() { <-sem }()
			defer func() {
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
				_ = c.Close()
			}()
			hd, br, err := readHeader(c)
			if err != nil {
				return
			}
			h.stream(ctx, hd, &bufferedConn{Conn: c, r: br})
		}()
	}
}

// close stops accepting, closes the open streams, waits for their handlers and removes the
// directory.
func (s *sessionSocket) close() error {
	_ = s.ln.Close()
	s.mu.Lock()
	s.closed = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return os.RemoveAll(s.dir)
}

func readHeader(c net.Conn) (streamHeader, *bufio.Reader, error) {
	_ = c.SetReadDeadline(time.Now().Add(headerTimeout))
	br := bufio.NewReaderSize(c, maxHeaderLine)
	line, err := br.ReadSlice('\n')
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return streamHeader{}, nil, fmt.Errorf("stream header: %w", err)
	}
	var h streamHeader
	if err := json.Unmarshal(line, &h); err != nil {
		return streamHeader{}, nil, fmt.Errorf("stream header: %w", err)
	}
	switch h.Kind {
	case kindSignal, kindMedia, kindEvent:
		if h.Target != "" {
			return streamHeader{}, nil, errors.New("stream header: unexpected target")
		}
	case kindProxy:
		if _, _, err := net.SplitHostPort(h.Target); err != nil {
			return streamHeader{}, nil, fmt.Errorf("stream header: proxy target: %w", err)
		}
	default:
		return streamHeader{}, nil, fmt.Errorf("stream header: kind %q", h.Kind)
	}
	return h, br, nil
}

// bufferedConn reads through r first: the header reader may hold bytes after the header.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// readLine reads one JSON line of at most limit bytes into v.
func readLine(r *bufio.Reader, limit int, v any) error {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > limit {
			return errors.New("line too long")
		}
		if err == nil {
			return json.Unmarshal(buf, v)
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			if errors.Is(err, io.EOF) && len(buf) > 0 {
				return json.Unmarshal(buf, v)
			}
			return err
		}
	}
}
