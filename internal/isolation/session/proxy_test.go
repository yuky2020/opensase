package session

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// fakeStreams answers proxy streams: port 80 as an HTTP server, other ports as an echo.
type fakeStreams struct {
	mu      sync.Mutex
	targets []string
}

func (f *fakeStreams) dial(_ context.Context, target string) (net.Conn, error) {
	f.mu.Lock()
	f.targets = append(f.targets, target)
	f.mu.Unlock()
	if strings.HasPrefix(target, "refused.") {
		return nil, errors.New("refused by the Edge")
	}
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		if strings.HasSuffix(target, ":80") {
			req, err := http.ReadRequest(bufio.NewReader(b))
			if err != nil {
				return
			}
			body := fmt.Sprintf("uri=%s host=%s proxyauth=%q", req.RequestURI, req.Host, req.Header.Get("Proxy-Authorization"))
			_, _ = fmt.Fprintf(b, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			return
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(b, buf); err == nil {
			_, _ = b.Write([]byte("echo:" + string(buf)))
		}
	}()
	return a, nil
}

func newProxy(t *testing.T) (*httptest.Server, *fakeStreams) {
	f := &fakeStreams{}
	srv := httptest.NewServer(&Proxy{Dial: f.dial})
	t.Cleanup(srv.Close)
	return srv, f
}

func TestProxyPlainHTTP(t *testing.T) {
	srv, f := newProxy(t)
	pu, _ := url.Parse(srv.URL)
	pu.User = url.UserPassword("u", "p")
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := c.Get("http://example.com/a/b?q=1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if got := string(b); got != `uri=/a/b?q=1 host=example.com proxyauth=""` {
		t.Fatalf("upstream saw %q", got)
	}
	if f.targets[0] != "example.com:80" {
		t.Fatalf("target %v", f.targets)
	}
}

func TestProxyConnect(t *testing.T) {
	srv, f := newProxy(t)
	c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// The first bytes of the tunnel follow the CONNECT head in the same write.
	_, _ = io.WriteString(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nhello")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	b := make([]byte, len("echo:hello"))
	if _, err := io.ReadFull(br, b); err != nil || string(b) != "echo:hello" {
		t.Fatalf("tunnel %q %v", b, err)
	}
	if f.targets[0] != "example.com:443" {
		t.Fatalf("target %v", f.targets)
	}
}

func TestProxyRefused(t *testing.T) {
	srv, _ := newProxy(t)
	cases := []struct{ req string }{
		{"CONNECT refused.example:443 HTTP/1.1\r\nHost: refused.example:443\r\n\r\n"},
		{"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n"},
		{"GET /local HTTP/1.1\r\nHost: example.com\r\n\r\n"},
		{"GET ftp://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"},
	}
	for _, tc := range cases {
		c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, tc.req)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || resp.StatusCode == http.StatusOK {
			t.Errorf("%q: %v %v", strings.SplitN(tc.req, "\r\n", 2)[0], resp, err)
		}
		_ = c.Close()
	}
}

func TestTarget(t *testing.T) {
	cases := []struct {
		in, def, want string
		ok            bool
	}{
		{"example.com:443", "", "example.com:443", true},
		{"example.com", "80", "example.com:80", true},
		{"[2001:db8::1]:443", "", "[2001:db8::1]:443", true},
		{"example.com", "", "", false},
		{"user@example.com:443", "", "", false},
		{"", "80", "", false},
	}
	for _, tc := range cases {
		got, ok := target(tc.in, tc.def)
		if ok != tc.ok || got != tc.want {
			t.Errorf("target(%q, %q) = %q %v", tc.in, tc.def, got, ok)
		}
	}
}
