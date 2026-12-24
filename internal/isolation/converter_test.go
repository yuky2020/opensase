package isolation

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/isolation/safecopy"
	"github.com/yuky2020/opensase/pkg/api"
)

func TestConvertArgs(t *testing.T) {
	got, err := convertArgs(testID, "opensase/isolation-converter:1", "runsc")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(got, " ")
	for _, want := range []string{
		"run --rm -i --name opensase-conv-" + testID,
		"--network none", "--log-driver none", "--read-only", "--cap-drop ALL", "--pull never",
		"--security-opt no-new-privileges", "--user 65534:65534", "--memory 768m --memory-swap 768m",
		"--cpus 1", "--pids-limit 64", "--runtime runsc",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("missing %q in %q", want, line)
		}
	}
	for _, a := range got {
		if a == "-v" || a == "--volume" || a == "--mount" || a == "-e" || strings.Contains(a, "privileged=") {
			t.Errorf("unexpected flag %q", a)
		}
	}
	if got[len(got)-1] != "opensase/isolation-converter:1" {
		t.Errorf("image is not the last argument: %q", line)
	}
	for _, bad := range [][2]string{{"../x", "img"}, {"", "img"}, {testID, ""}, {testID, "--privileged"}} {
		if _, err := convertArgs(bad[0], bad[1], ""); err == nil {
			t.Errorf("id %q image %q accepted", bad[0], bad[1])
		}
	}
}

// convRuntime is a fakeRuntime whose converter answers with fn.
type convRuntime struct {
	*fakeRuntime
	missing bool
	fn      func(ctx context.Context, in io.Reader, out io.Writer) error
}

func (r *convRuntime) ImageExists(context.Context, string) error {
	if r.missing {
		return errors.New("no such image")
	}
	return nil
}

func (r *convRuntime) Convert(ctx context.Context, _, _, _ string, in io.Reader, out io.Writer) error {
	return r.fn(ctx, in, out)
}

type convResult struct {
	st    safecopy.Status
	err   error
	pages []safecopy.Page
}

// runConversion starts an agent with rt, has the Edge ask for one conversion of file and
// returns what the Edge read.
func runConversion(t *testing.T, rt *convRuntime, file []byte, tune func(*agent)) convResult {
	t.Helper()
	res := make(chan convResult, 1)
	e := newFakeEdge(t)
	e.convert = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/isolation/conversions/"+testID {
			t.Errorf("path %s", r.URL.Path)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(file)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(file)
		_ = http.NewResponseController(w).Flush()
		var c convResult
		c.st, c.err = safecopy.Read(r.Body, func(p safecopy.Page) error {
			c.pages = append(c.pages, safecopy.Page{W: p.W, H: p.H, RGB: bytes.Clone(p.RGB)})
			return nil
		})
		res <- c
	}
	a := newAgent(slog.New(slog.DiscardHandler), rt, 1, t.TempDir())
	a.dial = e.dial
	a.memFree = func() (uint64, bool) { return 0, false }
	c, err := newConverter(t.Context(), rt, "img", "")
	if err != nil {
		t.Fatal(err)
	}
	a.convert = c
	if tune != nil {
		tune(a)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer func() { cancel(); a.closeAll(context.Background()) }()
	a.setEdges(ctx, []api.IsolationEdge{{EdgeID: "edge-1", Addr: "127.0.0.1:1"}})
	e.cmds <- api.IsolationCommand{Op: "convert", SessionID: testID}
	select {
	case r := <-res:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("no conversion result")
		return convResult{}
	}
}

func TestConversion(t *testing.T) {
	file := bytes.Repeat([]byte("%PDF-1.4 "), 100_000)
	rt := &convRuntime{fakeRuntime: newFakeRuntime(), fn: func(_ context.Context, in io.Reader, out io.Writer) error {
		b, err := io.ReadAll(in) // the file ends although the response stays open
		if err != nil || !bytes.Equal(b, file) {
			t.Errorf("converter read %d bytes, %v", len(b), err)
		}
		w := safecopy.NewWriter(out)
		_ = w.Page(2, 1, strings.NewReader("abcdef"))
		return w.Close(safecopy.StatusOK)
	}}
	r := runConversion(t, rt, file, nil)
	if r.err != nil || r.st != safecopy.StatusOK || len(r.pages) != 1 || string(r.pages[0].RGB) != "abcdef" {
		t.Fatalf("%+v", r)
	}
}

func TestConversionFailures(t *testing.T) {
	refused := func(_ context.Context, _ io.Reader, out io.Writer) error {
		_ = safecopy.NewWriter(out).Close(safecopy.StatusPassword)
		return errors.New("exit status 1")
	}
	hang := func(ctx context.Context, _ io.Reader, _ io.Writer) error { <-ctx.Done(); return ctx.Err() }
	crash := func(_ context.Context, _ io.Reader, out io.Writer) error {
		_, _ = out.Write([]byte{0, 0, 0, 9})
		return errors.New("killed")
	}
	tests := []struct {
		name string
		fn   func(context.Context, io.Reader, io.Writer) error
		tune func(*agent)
		st   safecopy.Status
		bad  bool
	}{
		{"refused by the converter", refused, nil, safecopy.StatusPassword, false},
		{"crash", crash, nil, safecopy.StatusFailed, true},
		{"timeout", hang, func(a *agent) { a.convert.timeout = 200 * time.Millisecond }, safecopy.StatusFailed, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := runConversion(t, &convRuntime{fakeRuntime: newFakeRuntime(), fn: tc.fn}, []byte("x"), tc.tune)
			if r.st != tc.st || (r.err != nil) != tc.bad {
				t.Fatalf("status %d, err %v", r.st, r.err)
			}
		})
	}
}

func TestConverterCapability(t *testing.T) {
	a := newAgent(slog.New(slog.DiscardHandler), newFakeRuntime(), 1, t.TempDir())
	if a.hello().Convert {
		t.Error("a node without converter declares it")
	}
	if _, err := newConverter(t.Context(), newFakeRuntime(), "img", ""); err == nil {
		t.Error("a runtime that cannot convert accepted")
	}
	if _, err := newConverter(t.Context(), &convRuntime{fakeRuntime: newFakeRuntime(), missing: true}, "img", ""); err == nil {
		t.Error("a missing image accepted")
	}
	a.convert = &converter{}
	if !a.hello().Convert {
		t.Error("capability not declared")
	}
}

func TestLimitWriter(t *testing.T) {
	var b bytes.Buffer
	l := &limitWriter{w: &b, n: 4}
	if _, err := l.Write([]byte("abcd")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write([]byte("e")); err == nil || b.Len() != 4 {
		t.Fatalf("over the limit: %v, %d bytes", err, b.Len())
	}
}
