package session

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Proxy is the HTTP proxy Chromium uses inside the container (--proxy-server). The container
// has no network: every connection becomes one proxy stream to the node agent, which sends it
// to the Edge as a CONNECT. A CONNECT to host:443 is one stream to host:443; a plain request
// for http://host/path is a stream to host:80 carrying that request in origin form.
type Proxy struct {
	// Dial opens a proxy stream to target ("host:port").
	Dial func(ctx context.Context, target string) (net.Conn, error)
	// Idle closes a tunnel after this long without traffic (default 5 minutes).
	Idle time.Duration
}

const proxyDefaultIdle = 5 * time.Minute

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		http.Error(w, "proxy: absolute http:// URL or CONNECT required", http.StatusBadRequest)
		return
	}
	p.forward(w, r)
}

// target returns host:port of an authority, with defaultPort when it has none.
func target(authority, defaultPort string) (string, bool) {
	if authority == "" || strings.ContainsAny(authority, "/@ ") {
		return "", false
	}
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		host, port = authority, defaultPort
	}
	host = strings.Trim(host, "[]")
	if host == "" || port == "" {
		return "", false
	}
	return net.JoinHostPort(host, port), true
}

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	t, ok := target(r.Host, "")
	if !ok {
		http.Error(w, "proxy: bad CONNECT target", http.StatusBadRequest)
		return
	}
	up, err := p.Dial(r.Context(), t)
	if err != nil {
		http.Error(w, "proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	c, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = c.Close()
		_ = up.Close()
		return
	}
	// Bytes the client sent after the CONNECT head are already buffered.
	if n := brw.Reader.Buffered(); n > 0 {
		b, _ := brw.Peek(n)
		if _, err := up.Write(b); err != nil {
			_ = c.Close()
			_ = up.Close()
			return
		}
	}
	p.pipe(c, up)
}

// forward sends one plain HTTP request over a new stream to host:80 and copies the response.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request) {
	t, ok := target(r.URL.Host, "80")
	if !ok {
		http.Error(w, "proxy: bad URL", http.StatusBadRequest)
		return
	}
	up, err := p.Dial(r.Context(), t)
	if err != nil {
		http.Error(w, "proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Close = true
	out.Header.Del("Proxy-Connection")
	out.Header.Del("Proxy-Authorization")
	if err := out.Write(up); err != nil { // origin form: path and Host header
		http.Error(w, "proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	resp, err := http.ReadResponse(bufio.NewReader(up), out)
	if err != nil {
		http.Error(w, "proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.Header().Del("Connection")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// pipe copies both ways until one side ends or nothing moves for p.Idle.
func (p *Proxy) pipe(a, b net.Conn) {
	idle := p.Idle
	if idle <= 0 {
		idle = proxyDefaultIdle
	}
	var once sync.Once
	stop := func() { once.Do(func() { _ = a.Close(); _ = b.Close() }) }
	t := time.AfterFunc(idle, stop)
	defer t.Stop()
	cp := func(dst, src net.Conn) {
		defer stop()
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				t.Reset(idle)
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); cp(a, b) }()
	go func() { defer wg.Done(); cp(b, a) }()
	wg.Wait()
}
