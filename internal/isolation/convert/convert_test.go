package convert

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"os/exec"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/internal/isolation/safecopy"
)

func runFile(t *testing.T, in []byte) (safecopy.Status, []safecopy.Page) {
	t.Helper()
	var out bytes.Buffer
	_ = Run(t.Context(), bytes.NewReader(in), &out, t.TempDir())

	var compressed bytes.Buffer
	z, err := flate.NewWriter(&compressed, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.Write(out.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}

	var pages []safecopy.Page
	st, err := safecopy.Read(&compressed, func(p safecopy.Page) error {
		pages = append(pages, safecopy.Page{
			W:   p.W,
			H:   p.H,
			RGB: bytes.Clone(p.RGB),
		})
		return nil
	})
	if err != nil {
		t.Fatalf("read page stream: %v", err)
	}
	return st, pages
}

// fixedQuantizer gives GIF encoding an exact palette entry for a solid test colour.
type fixedQuantizer struct{ p color.Palette }

func (q fixedQuantizer) Quantize(p color.Palette, _ image.Image) color.Palette {
	return append(p, q.p...)
}

func channelDiff(a, b uint8) int {
	if a > b {
		return int(a - b)
	}
	return int(b - a)
}

func TestPictures(t *testing.T) {
	want := color.NRGBA{R: 200, G: 30, B: 30, A: 255}
	img := image.NewNRGBA(image.Rect(0, 0, 40, 20))
	for y := range 20 {
		for x := range 40 {
			img.SetNRGBA(x, y, want)
		}
	}

	tests := []struct {
		name   string
		encode func(*bytes.Buffer, image.Image) error
	}{
		{
			name: "PNG",
			encode: func(buf *bytes.Buffer, m image.Image) error {
				return png.Encode(buf, m)
			},
		},
		{
			name: "JPEG",
			encode: func(buf *bytes.Buffer, m image.Image) error {
				return jpeg.Encode(buf, m, &jpeg.Options{Quality: 100})
			},
		},
		{
			name: "GIF",
			encode: func(buf *bytes.Buffer, m image.Image) error {
				return gif.Encode(buf, m, &gif.Options{
					Quantizer: fixedQuantizer{color.Palette{want, color.Black}},
				})
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := tc.encode(&buf, img); err != nil {
				t.Fatal(err)
			}
			st, pages := runFile(t, buf.Bytes())
			if st != safecopy.StatusOK || len(pages) != 1 {
				t.Fatalf("status %d, %d pages; want StatusOK and 1 page", st, len(pages))
			}
			p := pages[0]
			if p.W != 40 || p.H != 20 {
				t.Fatalf("page size %dx%d, want 40x20", p.W, p.H)
			}
			cx := p.W / 2
			cy := p.H / 2
			off := (cy*p.W + cx) * 3
			r, g, b := p.RGB[off], p.RGB[off+1], p.RGB[off+2]
			if channelDiff(r, want.R) > 12 || channelDiff(g, want.G) > 12 || channelDiff(b, want.B) > 12 {
				t.Errorf("centre pixel (%d,%d,%d), want within 12 of (%d,%d,%d)", r, g, b, want.R, want.G, want.B)
			}
		})
	}
}

func TestTransparentOnWhite(t *testing.T) {
	img := image.NewNRGBA(image.Rect(0, 0, 10, 10))
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	st, pages := runFile(t, buf.Bytes())
	if st != safecopy.StatusOK || len(pages) != 1 {
		t.Fatalf("status %d, %d pages; want StatusOK and 1 page", st, len(pages))
	}
	p := pages[0]
	n := 10 * 10 * 3
	if p.W != 10 || p.H != 10 || !bytes.Equal(p.RGB, bytes.Repeat([]byte{255}, n)) {
		t.Fatalf("got %dx%d page not filled with 255", p.W, p.H)
	}
}

func TestLargePictureScaled(t *testing.T) {
	img := image.NewGray(image.Rect(0, 0, 7016, 10))
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	st, pages := runFile(t, buf.Bytes())
	if st != safecopy.StatusOK || len(pages) != 1 {
		t.Fatalf("status %d, %d pages; want StatusOK and 1 page", st, len(pages))
	}
	if p := pages[0]; p.W != 3508 || p.H != 5 {
		t.Fatalf("page size %dx%d, want 3508x5", p.W, p.H)
	}
}

// exifJPEG builds a minimal JPEG prefix with one EXIF orientation entry.
func exifJPEG(bo string, v uint16) []byte {
	var o binary.AppendByteOrder = binary.BigEndian
	if bo == "II" {
		o = binary.LittleEndian
	}
	var t []byte
	t = append(t, bo...)
	t = o.AppendUint16(t, 42)
	t = o.AppendUint32(t, 8)
	t = o.AppendUint16(t, 1)      // one IFD entry
	t = o.AppendUint16(t, 0x0112) // orientation tag
	t = o.AppendUint16(t, 3)      // SHORT
	t = o.AppendUint32(t, 1)      // count
	t = o.AppendUint16(t, v)
	t = o.AppendUint16(t, 0)
	t = o.AppendUint32(t, 0)

	seg := append([]byte("Exif\x00\x00"), t...)
	segLen := 2 + len(seg)
	out := []byte{0xff, 0xd8, 0xff, 0xe1}
	out = binary.BigEndian.AppendUint16(out, uint16(segLen))
	return append(out, seg...)
}

func TestOrientation(t *testing.T) {
	type testCase struct {
		name string
		in   []byte
		want int
	}
	tests := []testCase{
		{name: "no exif", in: []byte{0xff, 0xd8, 0xff, 0xd9}, want: 1},
		{name: "empty", in: nil, want: 1},
	}
	for _, bo := range []string{"II", "MM"} {
		for v := uint16(1); v <= 8; v++ {
			tests = append(tests, testCase{
				name: fmt.Sprintf("%s/%d", bo, v),
				in:   exifJPEG(bo, v),
				want: int(v),
			})
		}
		for _, v := range []uint16{0, 9} {
			tests = append(tests, testCase{
				name: fmt.Sprintf("%s/%d", bo, v),
				in:   exifJPEG(bo, v),
				want: 1,
			})
		}
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := orientation(tc.in); got != tc.want {
				t.Errorf("orientation = %d, want %d", got, tc.want)
			}
		})
	}

	// Truncating a valid header at any length must not panic.
	for _, bo := range []string{"II", "MM"} {
		hdr := exifJPEG(bo, 6)
		for n := 0; n <= len(hdr); n++ {
			if got := orientation(hdr[:n]); got < 1 || got > 8 {
				t.Fatalf("%s prefix %d: orientation = %d", bo, n, got)
			}
		}
	}
}

func TestFlattenOrientation(t *testing.T) {
	red := [3]byte{255, 0, 0}
	blue := [3]byte{0, 0, 255}
	img := image.NewNRGBA(image.Rect(0, 0, 2, 1))
	img.SetNRGBA(0, 0, color.NRGBA{R: 255, A: 255})
	img.SetNRGBA(1, 0, color.NRGBA{B: 255, A: 255})

	tests := []struct {
		o    int
		w, h int
		px   [3]byte
	}{
		{1, 2, 1, red},
		{2, 2, 1, blue},
		{3, 2, 1, blue},
		{6, 1, 2, red},
		{8, 1, 2, blue},
	}
	for _, tc := range tests {
		pg := flatten(img, tc.o)
		got := [3]byte(pg.RGB[:3])
		if pg.W != tc.w || pg.H != tc.h || got != tc.px {
			t.Errorf("orientation %d: got %dx%d %v, want %dx%d %v", tc.o, pg.W, pg.H, got, tc.w, tc.h, tc.px)
		}
	}
}

func TestRefused(t *testing.T) {
	overLimit := safecopy.MaxFile + 1
	tests := []struct {
		name string
		in   []byte
		want safecopy.Status
	}{
		{"empty", nil, safecopy.StatusUnsupported},
		{"MZ executable", []byte("MZ\x90\x00"), safecopy.StatusUnsupported},
		{"bad PNG", []byte("\x89PNG\r\n\x1a\ngarbage"), safecopy.StatusFailed},
		{"too large", make([]byte, overLimit), safecopy.StatusTooLarge},
		{"huge GIF dimensions", []byte("GIF89a\xff\xff\xff\xff\x00\x00\x00"), safecopy.StatusTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, pages := runFile(t, tc.in)
			if st != tc.want || len(pages) != 0 {
				t.Fatalf("status %d, %d pages; want %d and 0 pages", st, len(pages), tc.want)
			}
		})
	}
}

func TestPPMHeader(t *testing.T) {
	tests := []struct {
		in      string
		w, h    int
		wantErr bool
	}{
		{"P6\n3 2\n255\n", 3, 2, false},
		{"P5\n3 2\n255\n", 0, 0, true},
		{"P6\n3 2\n65535\n", 0, 0, true},
		{"P6\n999999 2\n255\n", 0, 0, true},
		{"P6\n-3 x\n255\n", 0, 0, true},
		{"", 0, 0, true},
	}
	for _, tc := range tests {
		w, h, err := ppmHeader(strings.NewReader(tc.in))
		if tc.wantErr {
			if err == nil {
				t.Errorf("ppmHeader(%q) = %d,%d, nil; want error", tc.in, w, h)
			}
			continue
		}
		if err != nil || w != tc.w || h != tc.h {
			t.Errorf("ppmHeader(%q) = %d,%d, %v; want %d,%d, nil", tc.in, w, h, err, tc.w, tc.h)
		}
	}
}

func TestLongSide(t *testing.T) {
	tests := []struct {
		w, h string
		want int
	}{
		{"595.32", "841.92", 1754},
		{"300", "300", 625},
		{"14400", "1", 3508},
		{"0", "0", 1},
		{"x", "", 1},
	}
	for _, tc := range tests {
		if got := longSide(tc.w, tc.h); got != tc.want {
			t.Errorf("longSide(%q, %q) = %d, want %d", tc.w, tc.h, got, tc.want)
		}
	}
}

// buildPDF writes a minimal PDF with one blank page per MediaBox and a valid xref table.
func buildPDF(boxes [][2]int) []byte {
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")

	n := len(boxes)
	offsets := make([]int, 0, 2+n)
	addObj := func(id int, body string) {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", id, body)
	}

	addObj(1, "<< /Type /Catalog /Pages 2 0 R >>")

	var kids strings.Builder
	for i := range n {
		if i > 0 {
			kids.WriteByte(' ')
		}
		id := 3 + i
		fmt.Fprintf(&kids, "%d 0 R", id)
	}
	addObj(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", kids.String(), n))

	for i, b := range boxes {
		id := 3 + i
		addObj(id, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << >> >>", b[0], b[1]))
	}

	xref := buf.Len()
	size := 1 + len(offsets)
	fmt.Fprintf(&buf, "xref\n0 %d\n", size)
	buf.WriteString("0000000000 65535 f \n")
	for _, off := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", size, xref)
	return buf.Bytes()
}

func TestPDF(t *testing.T) {
	if _, err := exec.LookPath("pdfinfo"); err != nil {
		t.Skip("pdfinfo not installed")
	}
	if _, err := exec.LookPath("pdftoppm"); err != nil {
		t.Skip("pdftoppm not installed")
	}

	many := make([][2]int, 101)
	for i := range many {
		many[i] = [2]int{300, 300}
	}

	tests := []struct {
		name  string
		in    []byte
		want  safecopy.Status
		pages [][2]int
	}{
		{
			name:  "single page",
			in:    buildPDF([][2]int{{300, 300}}),
			want:  safecopy.StatusOK,
			pages: [][2]int{{625, 625}},
		},
		{
			name:  "different page sizes",
			in:    buildPDF([][2]int{{300, 300}, {600, 300}}),
			want:  safecopy.StatusOK,
			pages: [][2]int{{625, 625}, {1250, 625}},
		},
		{
			name: "too many pages",
			in:   buildPDF(many),
			want: safecopy.StatusTooLarge,
		},
		{
			name: "garbage PDF",
			in:   []byte("%PDF-1.7\ngarbage"),
			want: safecopy.StatusFailed,
		},
		{
			name:  "oversized page clamped",
			in:    buildPDF([][2]int{{14400, 14400}}),
			want:  safecopy.StatusOK,
			pages: [][2]int{{3508, 3508}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, pages := runFile(t, tc.in)
			if st != tc.want || len(pages) != len(tc.pages) {
				t.Fatalf("status %d, %d pages; want %d and %d pages", st, len(pages), tc.want, len(tc.pages))
			}
			for i, want := range tc.pages {
				if pages[i].W != want[0] || pages[i].H != want[1] {
					t.Errorf("page %d: %dx%d, want %dx%d", i+1, pages[i].W, pages[i].H, want[0], want[1])
				}
			}
		})
	}
}
