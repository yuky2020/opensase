// Package convert turns one untrusted file into raw pages (ADR-0073). It runs only inside the
// one-shot converter container: it hands PDF files to poppler, which may be exploited by them,
// so nothing here is a security boundary. The container is.
package convert

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"

	"golang.org/x/image/draw"
	"golang.org/x/image/webp"

	"github.com/yuky2020/opensase/internal/isolation/safecopy"
)

// maxPixels bounds the picture that is decoded: a 48-megapixel phone photo fits.
const maxPixels = 50_000_000

// statusError ends a conversion with a status the user gets an explanation for.
type statusError safecopy.Status

func (e statusError) Error() string { return fmt.Sprintf("conversion status %d", uint8(e)) }

// Run converts the file read from in and writes the page stream to out. dir is a scratch
// directory. The returned error is the cause of a status other than StatusOK, which out
// already carries.
func Run(ctx context.Context, in io.Reader, out io.Writer, dir string) error {
	w := safecopy.NewWriter(out)
	err := run(ctx, in, w, dir)
	st := safecopy.StatusOK
	if err != nil {
		st = safecopy.StatusFailed
		var se statusError
		if errors.As(err, &se) {
			st = safecopy.Status(se)
		}
	}
	return errors.Join(err, w.Close(st))
}

func run(ctx context.Context, in io.Reader, w *safecopy.Writer, dir string) error {
	b, err := io.ReadAll(io.LimitReader(in, safecopy.MaxFile+1))
	if err != nil {
		return err
	}
	if len(b) > safecopy.MaxFile {
		return statusError(safecopy.StatusTooLarge)
	}
	switch t := safecopy.Sniff(b); t {
	case safecopy.TypePDF:
		return pdf(ctx, b, w, dir)
	case "":
		return statusError(safecopy.StatusUnsupported)
	default:
		return picture(b, t, w)
	}
}

// --- pictures ---

func picture(b []byte, t safecopy.Type, w *safecopy.Writer) error {
	var config func(io.Reader) (image.Config, error)
	var decode func(io.Reader) (image.Image, error)
	switch t {
	case safecopy.TypePNG:
		config, decode = png.DecodeConfig, png.Decode
	case safecopy.TypeJPEG:
		config, decode = jpeg.DecodeConfig, jpeg.Decode
	case safecopy.TypeGIF:
		config, decode = gif.DecodeConfig, gif.Decode // the first frame
	case safecopy.TypeWebP:
		config, decode = webp.DecodeConfig, webp.Decode
	default:
		return statusError(safecopy.StatusUnsupported)
	}
	cfg, err := config(bytes.NewReader(b))
	if err != nil {
		return err
	}
	if cfg.Width <= 0 || cfg.Height <= 0 {
		return errors.New("empty picture")
	}
	if cfg.Width > maxPixels/cfg.Height {
		return statusError(safecopy.StatusTooLarge)
	}
	img, err := decode(bytes.NewReader(b))
	if err != nil {
		return err
	}
	o := 1
	if t == safecopy.TypeJPEG {
		o = orientation(b)
	}
	pg := flatten(img, o)
	return w.Page(pg.W, pg.H, bytes.NewReader(pg.RGB))
}

// flatten scales img to fit a page, puts it on white and turns it upright (EXIF orientation o).
func flatten(img image.Image, o int) safecopy.Page {
	r := img.Bounds()
	sw, sh := fit(r.Dx(), r.Dy())
	dst := image.NewRGBA(image.Rect(0, 0, sw, sh))
	draw.Draw(dst, dst.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.ApproxBiLinear.Scale(dst, dst.Bounds(), img, r, draw.Over, nil)
	w, h := sw, sh
	if o >= 5 {
		w, h = sh, sw
	}
	rgb := make([]byte, 0, w*h*3)
	for y := range h {
		for x := range w {
			sx, sy := x, y
			switch o {
			case 2:
				sx = sw - 1 - x
			case 3:
				sx, sy = sw-1-x, sh-1-y
			case 4:
				sy = sh - 1 - y
			case 5:
				sx, sy = y, x
			case 6:
				sx, sy = y, sh-1-x
			case 7:
				sx, sy = sw-1-y, sh-1-x
			case 8:
				sx, sy = sw-1-y, x
			}
			p := dst.Pix[sy*dst.Stride+sx*4:]
			rgb = append(rgb, p[0], p[1], p[2])
		}
	}
	return safecopy.Page{W: w, H: h, RGB: rgb}
}

// fit scales w x h down so that the longest side is at most MaxSide.
func fit(w, h int) (int, int) {
	if m := max(w, h); m > safecopy.MaxSide {
		return max(1, w*safecopy.MaxSide/m), max(1, h*safecopy.MaxSide/m)
	}
	return w, h
}

// --- PDF ---

var (
	pagesLine = regexp.MustCompile(`(?m)^Pages:\s+(\d+)\s*$`)
	sizeLine  = regexp.MustCompile(`(?m)^Page\s+(\d+) size:\s+([0-9.]+) x ([0-9.]+) pts`)
	password  = []byte("Incorrect password")
)

func pdf(ctx context.Context, b []byte, w *safecopy.Writer, dir string) error {
	path := filepath.Join(dir, "in.pdf")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	var stderr headBuf
	cmd := exec.CommandContext(ctx, "pdfinfo", "-f", "1", "-l", strconv.Itoa(safecopy.MaxPages), path) //nolint:gosec // G204: fixed arguments, path chosen here
	cmd.Stderr = &stderr
	info, err := cmd.Output()
	if err != nil {
		if bytes.Contains(stderr.b, password) {
			return statusError(safecopy.StatusPassword)
		}
		return fmt.Errorf("pdfinfo: %w", err)
	}
	m := pagesLine.FindSubmatch(info)
	if m == nil {
		return errors.New("pdfinfo: no page count")
	}
	n, err := strconv.Atoi(string(m[1]))
	if err != nil || n > safecopy.MaxPages {
		return statusError(safecopy.StatusTooLarge)
	}
	sizes := sizeLine.FindAllSubmatch(info, -1)
	if n < 1 || len(sizes) != n {
		return fmt.Errorf("pdfinfo: %d pages, %d sizes", n, len(sizes))
	}
	for i, s := range sizes {
		if err := pdfPage(ctx, path, i+1, longSide(string(s[2]), string(s[3])), w); err != nil {
			return fmt.Errorf("page %d: %w", i+1, err)
		}
	}
	return nil
}

// longSide is the longest side in pixels of a page of w x h points.
func longSide(w, h string) int {
	a, _ := strconv.ParseFloat(w, 64)
	b, _ := strconv.ParseFloat(h, 64)
	px := math.Ceil(max(a, b) * safecopy.DPI / 72)
	if !(px >= 1) { // also NaN
		return 1
	}
	return int(min(px, safecopy.MaxSide))
}

// pdfPage renders one page. Each page is a process of its own, so that the size of one page
// does not decide the resolution of the others.
func pdfPage(ctx context.Context, path string, n, side int, w *safecopy.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	no := strconv.Itoa(n)
	cmd := exec.CommandContext(ctx, "pdftoppm", "-q", "-cropbox", "-f", no, "-l", no, "-scale-to", strconv.Itoa(side), path) //nolint:gosec // G204: numbers and a path chosen here
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	pw, ph, err := ppmHeader(out)
	if err == nil {
		err = w.Page(pw, ph, out)
	}
	if err != nil {
		cancel()
		_ = cmd.Wait()
		return err
	}
	return cmd.Wait()
}

// ppmHeader reads "P6 <width> <height> 255" and the single white space after it.
func ppmHeader(r io.Reader) (w, h int, err error) {
	var f [4]string
	var b [1]byte
	for i := 0; i < len(f); {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, 0, fmt.Errorf("ppm: %w", err)
		}
		switch b[0] {
		case ' ', '\n', '\t', '\r':
			if f[i] != "" {
				i++
			}
		default:
			if f[i] += string(b[:]); len(f[i]) > 5 {
				return 0, 0, errors.New("ppm: bad header")
			}
		}
	}
	w, err1 := strconv.Atoi(f[1])
	h, err2 := strconv.Atoi(f[2])
	if f[0] != "P6" || f[3] != "255" || err1 != nil || err2 != nil {
		return 0, 0, errors.New("ppm: bad header")
	}
	return w, h, nil
}

// headBuf keeps the first 4 KiB written to it.
type headBuf struct{ b []byte }

func (t *headBuf) Write(p []byte) (int, error) {
	t.b = append(t.b, p[:min(len(p), 4096-len(t.b))]...)
	return len(p), nil
}
