package isolation

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadHeader(t *testing.T) {
	cases := []struct {
		line string
		ok   bool
		kind string
	}{
		{`{"kind":"signal"}`, true, kindSignal},
		{`{"kind":"media"}`, true, kindMedia},
		{`{"kind":"event"}`, true, kindEvent},
		{`{"kind":"proxy","target":"example.com:443"}`, true, kindProxy},
		{`{"kind":"proxy"}`, false, ""},
		{`{"kind":"proxy","target":"example.com"}`, false, ""},
		{`{"kind":"signal","target":"x:1"}`, false, ""},
		{`{"kind":"shell"}`, false, ""},
		{`not json`, false, ""},
		{`{"kind":"media","pad":"` + strings.Repeat("a", 2000) + `"}`, false, ""},
	}
	for _, tc := range cases {
		a, b := net.Pipe()
		go func() {
			_, _ = io.WriteString(a, tc.line+"\nrest")
			_ = a.Close()
		}()
		h, br, err := readHeader(b)
		if (err == nil) != tc.ok || h.Kind != tc.kind {
			t.Errorf("%.40q: %+v %v", tc.line, h, err)
		}
		if err == nil {
			// Bytes after the header stay readable.
			rest, _ := io.ReadAll(&bufferedConn{Conn: b, r: br})
			if string(rest) != "rest" {
				t.Errorf("%.40q: rest %q", tc.line, rest)
			}
		}
		_ = b.Close()
	}
}

func TestReadLineLimit(t *testing.T) {
	var v map[string]string
	r := bufio.NewReaderSize(strings.NewReader(`{"a":"`+strings.Repeat("x", 100)+`"}`+"\n"), 16)
	if err := readLine(r, 64, &v); err == nil {
		t.Fatal("over-long line accepted")
	}
	r = bufio.NewReaderSize(strings.NewReader(`{"a":"`+strings.Repeat("x", 100)+`"}`+"\n"), 16)
	if err := readLine(r, 1024, &v); err != nil || len(v["a"]) != 100 {
		t.Fatalf("%v %d", err, len(v["a"]))
	}
}

type recordStreams struct{ got chan streamHeader }

func (r *recordStreams) stream(_ context.Context, h streamHeader, c net.Conn) {
	b := make([]byte, 4)
	_, _ = io.ReadFull(c, b)
	_, _ = c.Write(b)
	r.got <- h
}

func TestSessionSocket(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sessions", testID)
	s, err := listenSession(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(dir, socketName)); err != nil || st.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket: %v %v", st, err)
	}
	h := &recordStreams{got: make(chan streamHeader, 1)}
	go s.serve(context.Background(), h)
	c, err := net.Dial("unix", filepath.Join(dir, socketName))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, `{"kind":"proxy","target":"example.com:443"}`+"\nping")
	b := make([]byte, 4)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "ping" {
		t.Fatalf("echo %q %v", b, err)
	}
	if got := <-h.got; got.Kind != kindProxy || got.Target != "example.com:443" {
		t.Fatalf("header %+v", got)
	}
	_ = c.Close()
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("session directory left: %v", err)
	}
}
