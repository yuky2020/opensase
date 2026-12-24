package safecopy

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func solid(w, h int, r, g, b byte) Page {
	return Page{W: w, H: h, RGB: bytes.Repeat([]byte{r, g, b}, w*h)}
}

func TestPDF(t *testing.T) {
	var d PDF
	for _, p := range []Page{solid(1240, 1754, 255, 255, 255), solid(300, 200, 200, 30, 30), solid(1, 1, 0, 0, 0)} {
		if err := d.AddPage(p); err != nil {
			t.Fatal(err)
		}
	}
	b, err := d.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"/Count 3>>", "/ColorSpace/DeviceGray", "/ColorSpace/DeviceRGB", "MediaBox[0 0 595.20 841.92]"} {
		if !bytes.Contains(b, []byte(want)) {
			t.Errorf("%q missing", want)
		}
	}
	if Sniff(b) != Type("pdf") {
		t.Error("not a PDF")
	}
	// Two independent readers accept the structure.
	path := filepath.Join(t.TempDir(), "copy.pdf")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range [][]string{{"qpdf", "--check", path}, {"pdfinfo", path}} {
		if _, err := exec.LookPath(cmd[0]); err != nil {
			t.Logf("%s not installed", cmd[0])
			continue
		}
		out, err := exec.Command(cmd[0], cmd[1:]...).CombinedOutput()
		if err != nil || strings.Contains(strings.ToLower(string(out)), "warning") {
			t.Errorf("%s: %v\n%s", cmd[0], err, out)
		}
	}
}

func TestPDFLimits(t *testing.T) {
	var d PDF
	if _, err := d.Bytes(); err == nil {
		t.Error("a copy without pages")
	}
	if err := d.AddPage(Page{W: 2, H: 2, RGB: make([]byte, 3)}); !errors.Is(err, ErrStream) {
		t.Errorf("short page: %v", err)
	}
	got := 0
	d.Grow = func(n int) bool { got += n; return got < 4000 }
	var err error
	for range 10 {
		if err = d.AddPage(solid(8, 8, 1, 2, 3)); err != nil {
			break
		}
	}
	if !errors.Is(err, ErrCopySize) {
		t.Errorf("no limit: %v", err)
	}
}
