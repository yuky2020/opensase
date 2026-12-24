package safecopy

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"strconv"
)

// MaxCopy bounds the PDF of a safe copy.
const MaxCopy = 64 << 20

// ErrCopySize is a copy over MaxCopy, or over what the caller could reserve.
var ErrCopySize = errors.New("safecopy: the copy is too large")

const jpegQuality = 85

// PDF builds the safe copy: one JPEG picture per page and the few objects around it. Only the
// numbers of Page and the output of Go's own encoder go into it, never bytes from elsewhere.
type PDF struct {
	// Grow, when set, is called with the number of bytes about to be added; false stops the
	// copy.
	Grow func(n int) bool

	buf  bytes.Buffer
	off  []int // of object i+1; 0 for the catalog and the page tree until Bytes
	jpg  bytes.Buffer
	gray *image.Gray
	rgba *image.RGBA
	n    int
}

const pdfHeader = "%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"

// AddPage encodes p as the next page.
func (d *PDF) AddPage(p Page) error {
	if !validSize(p.W, p.H) || len(p.RGB) != p.W*p.H*3 {
		return ErrStream
	}
	d.jpg.Reset()
	img, space := d.picture(p)
	if err := jpeg.Encode(&d.jpg, img, &jpeg.Options{Quality: jpegQuality}); err != nil {
		return err
	}
	if d.n == 0 {
		d.buf.WriteString(pdfHeader)
		d.off = make([]int, 2)
	}
	w, h := points(p.W), points(p.H)
	page := len(d.off) + 1
	content := fmt.Sprintf("q %s 0 0 %s 0 0 cm /I Do Q", w, h)
	d.jpg.WriteString("\nendstream")
	if need := d.jpg.Len() + 1024; d.buf.Len()+need > MaxCopy || (d.Grow != nil && !d.Grow(need)) {
		return ErrCopySize
	}
	d.obj(fmt.Sprintf("<</Type/Page/Parent 2 0 R/MediaBox[0 0 %s %s]/Contents %d 0 R/Resources<</XObject<</I %d 0 R>>>>>>", w, h, page+1, page+2), nil)
	d.obj(fmt.Sprintf("<</Length %d>>stream\n%s\nendstream", len(content), content), nil)
	d.obj(fmt.Sprintf("<</Type/XObject/Subtype/Image/Width %d/Height %d/ColorSpace/%s/BitsPerComponent 8/Filter/DCTDecode/Length %d>>stream\n",
		p.W, p.H, space, d.jpg.Len()-len("\nendstream")), d.jpg.Bytes())
	d.n++
	return nil
}

func (d *PDF) obj(head string, data []byte) {
	d.off = append(d.off, d.buf.Len())
	fmt.Fprintf(&d.buf, "%d 0 obj\n%s", len(d.off), head)
	d.buf.Write(data)
	d.buf.WriteString("\nendobj\n")
}

// picture returns p for the JPEG encoder: gray when it has no colour, which most documents
// do not, for sharper text and a smaller file.
func (d *PDF) picture(p Page) (image.Image, string) {
	r := image.Rect(0, 0, p.W, p.H)
	gray := true
	for i := 0; i < len(p.RGB); i += 3 {
		if p.RGB[i] != p.RGB[i+1] || p.RGB[i] != p.RGB[i+2] {
			gray = false
			break
		}
	}
	if gray {
		if d.gray == nil || d.gray.Rect != r {
			d.gray = image.NewGray(r)
		}
		for i := range d.gray.Pix {
			d.gray.Pix[i] = p.RGB[i*3]
		}
		return d.gray, "DeviceGray"
	}
	if d.rgba == nil || d.rgba.Rect != r {
		d.rgba = image.NewRGBA(r)
	}
	for i, j := 0, 0; i < len(p.RGB); i, j = i+3, j+4 {
		copy(d.rgba.Pix[j:j+3], p.RGB[i:i+3])
		d.rgba.Pix[j+3] = 255
	}
	return d.rgba, "DeviceRGB"
}

func points(px int) string { return strconv.FormatFloat(float64(px)*72/DPI, 'f', 2, 64) }

// Bytes ends the document and returns it. It needs at least one page.
func (d *PDF) Bytes() ([]byte, error) {
	if d.n == 0 {
		return nil, errors.New("safecopy: no pages")
	}
	d.off[0] = d.buf.Len()
	d.buf.WriteString("1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n")
	d.off[1] = d.buf.Len()
	d.buf.WriteString("2 0 obj\n<</Type/Pages/Kids[")
	for i := range d.n {
		fmt.Fprintf(&d.buf, "%d 0 R ", 3+i*3)
	}
	fmt.Fprintf(&d.buf, "]/Count %d>>\nendobj\n", d.n)
	x := d.buf.Len()
	fmt.Fprintf(&d.buf, "xref\n0 %d\n0000000000 65535 f \n", len(d.off)+1)
	for _, o := range d.off {
		fmt.Fprintf(&d.buf, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&d.buf, "trailer\n<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n", len(d.off)+1, x)
	return d.buf.Bytes(), nil
}
