//go:build isolationsmoke

package isolation

// The converter image with the node's own arguments (ADR-0073), on ordinary and on hostile
// files. Needs Docker and the image in OPENSASE_CONVERTER_IMAGE (default
// opensase/isolation-converter:dev); OPENSASE_CONVERTER_RUNTIME=runsc runs it under gVisor.

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/isolation/safecopy"
)

func converterImage() string {
	if v := os.Getenv("OPENSASE_CONVERTER_IMAGE"); v != "" {
		return v
	}
	return "opensase/isolation-converter:dev"
}

// pdfWith builds a PDF from its objects, numbered from 1; object 1 is the catalog.
func pdfWith(objs ...string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	off := make([]int, len(objs))
	for i, o := range objs {
		off[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	x := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, o := range off {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, x)
	return b.Bytes()
}

func onePage(contents string, extra string) []byte {
	return pdfWith("<</Type/Catalog/Pages 2 0 R"+extra+">>", "<</Type/Pages/Kids[3 0 R]/Count 1>>",
		"<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 300]/Contents 4 0 R>>", contents)
}

func stream(dict string, b []byte) string {
	return fmt.Sprintf("<<%s/Length %d>>stream\n%s\nendstream", dict, len(b), b)
}

func TestConverterImage(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed")
	}
	locked, err := os.ReadFile("testdata/password.pdf")
	if err != nil {
		t.Fatal(err)
	}
	var bomb bytes.Buffer
	z := zlib.NewWriter(&bomb)
	_, _ = io.CopyN(z, zeros{}, 4<<30)
	_ = z.Close()
	var picture bytes.Buffer
	img := image.NewNRGBA(image.Rect(0, 0, 400, 200))
	for i := range img.Pix {
		img.Pix[i] = 255
	}
	img.Set(0, 0, color.NRGBA{R: 255, A: 255})
	_ = png.Encode(&picture, img)
	red := stream("", []byte("1 0 0 rg 0 0 300 300 re f"))

	tests := []struct {
		name  string
		in    []byte
		st    safecopy.Status
		pages int
		check func(t *testing.T, p safecopy.Page)
	}{
		{"text", smokePDF(), safecopy.StatusOK, 1, func(t *testing.T, p safecopy.Page) {
			if p.W != 625 || p.H != 625 {
				t.Errorf("page %dx%d", p.W, p.H)
			}
			dark := 0
			for i := 0; i < len(p.RGB); i += 3 {
				if p.RGB[i] < 100 {
					dark++
				}
			}
			if dark < 200 {
				t.Errorf("only %d dark pixels: the text is missing", dark)
			}
		}},
		{"colour", onePage(red, ""), safecopy.StatusOK, 1, func(t *testing.T, p safecopy.Page) {
			if !bytes.Equal(p.RGB[:3], []byte{255, 0, 0}) {
				t.Errorf("first pixel %v", p.RGB[:3])
			}
		}},
		{"picture", picture.Bytes(), safecopy.StatusOK, 1, nil},
		{"password", locked, safecopy.StatusPassword, 0, nil},
		{"program", []byte("MZ\x90\x00 not a document"), safecopy.StatusUnsupported, 0, nil},
		{"garbage", []byte("%PDF-1.7\n" + strings.Repeat("\xff\x00obj<<", 5000)), safecopy.StatusFailed, 0, nil},
		{"javascript and launch", onePage(red, "/OpenAction<</S/Launch/F(/bin/sh)>>/Names<</JavaScript<</Names[(a)<</S/JavaScript/JS(app.alert\\(1\\))>>]>>>>"),
			safecopy.StatusOK, 1, nil},
		// The rest may end in any way but a success with more pages than asked, and in time.
		{"content that inflates to 4 GB", onePage(stream("/Filter/FlateDecode", bomb.Bytes()), ""), 255, 0, nil},
		{"picture of 100000x100000", pdfWith("<</Type/Catalog/Pages 2 0 R>>", "<</Type/Pages/Kids[3 0 R]/Count 1>>",
			"<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 300]/Contents 4 0 R/Resources<</XObject<</I 5 0 R>>>>>>",
			stream("", []byte("300 0 0 300 0 0 cm /I Do")),
			stream("/Type/XObject/Subtype/Image/Width 100000/Height 100000/BitsPerComponent 8/ColorSpace/DeviceRGB/Filter/FlateDecode", bomb.Bytes()[:1<<20])),
			255, 0, nil},
		{"page tree that contains itself", pdfWith("<</Type/Catalog/Pages 2 0 R>>", "<</Type/Pages/Kids[2 0 R 2 0 R]/Count 50>>"), 255, 0, nil},
		{"form that draws itself", pdfWith("<</Type/Catalog/Pages 2 0 R>>", "<</Type/Pages/Kids[3 0 R]/Count 1>>",
			"<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 300]/Contents 4 0 R/Resources<</XObject<</F 5 0 R>>>>>>",
			stream("", []byte("/F Do")),
			stream("/Type/XObject/Subtype/Form/BBox[0 0 300 300]/Resources<</XObject<</F 5 0 R>>>>", []byte("/F Do /F Do"))), 255, 0, nil},
		{"huge page", pdfWith("<</Type/Catalog/Pages 2 0 R>>", "<</Type/Pages/Kids[3 0 R]/Count 1>>",
			"<</Type/Page/Parent 2 0 R/MediaBox[0 0 1e9 1e9]>>"), 255, 0, nil},
	}
	rt, _ := NewCLIRuntime("docker")
	conv := rt.(FileConverter)
	if err := conv.ImageExists(context.Background(), converterImage()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id := fmt.Sprintf("%032x", time.Now().UnixNano())
			ctx, cancel := context.WithTimeout(context.Background(), safecopy.Timeout)
			defer cancel()
			start := time.Now()
			pr, pw := io.Pipe()
			go func() {
				zw, _ := flate.NewWriter(pw, flate.BestSpeed)
				err := conv.Convert(ctx, id, converterImage(), os.Getenv("OPENSASE_CONVERTER_RUNTIME"), bytes.NewReader(tc.in),
					&limitWriter{w: zw, n: safecopy.MaxStream})
				t.Logf("container: %v", err)
				_ = zw.Close()
				_ = pw.Close()
			}()
			pages := 0
			st, err := safecopy.Read(pr, func(p safecopy.Page) error {
				pages++
				if tc.check != nil {
					tc.check(t, p)
				}
				return nil
			})
			_, _ = io.Copy(io.Discard, pr)
			t.Logf("status %d, %d pages, %v, %s", st, pages, err, time.Since(start).Round(time.Millisecond))
			if tc.st != 255 && (st != tc.st || err != nil || pages != tc.pages) {
				t.Errorf("want status %d with %d pages", tc.st, tc.pages)
			}
			if d := time.Since(start); d > safecopy.Timeout+15*time.Second {
				t.Errorf("took %s", d)
			}
			if out, _ := exec.Command("docker", "ps", "-aq", "--filter", "name="+convPrefix+id).Output(); len(bytes.TrimSpace(out)) > 0 {
				t.Error("the container is still there")
			}
		})
	}
}

// A conversion that is given up takes its container with it.
func TestConverterCancelled(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed")
	}
	rt, _ := NewCLIRuntime("docker")
	id := fmt.Sprintf("%032x", time.Now().UnixNano())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stuck, w := io.Pipe()                                    // a file that never ends
	defer context.AfterFunc(ctx, func() { _ = w.Close() })() // like the body of the Edge's answer
	if err := rt.(FileConverter).Convert(ctx, id, converterImage(), os.Getenv("OPENSASE_CONVERTER_RUNTIME"), stuck, io.Discard); err == nil {
		t.Fatal("no error")
	}
	if out, _ := exec.Command("docker", "ps", "-aq", "--filter", "name="+convPrefix+id).Output(); len(bytes.TrimSpace(out)) > 0 {
		t.Error("the container is still there")
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
