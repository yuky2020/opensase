// Package safecopy holds what the converter, the isolation node and the Edge share about safe
// copies of downloads (ADR-0073): the limits, the file types, and the stream of raw pages that
// is the only thing a converter may send.
package safecopy

import (
	"bufio"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// Limits of one conversion.
const (
	MaxFile    = 20 << 20 // original file, bytes
	MaxPages   = 100
	MaxSide    = 3508    // longest side of a page, pixels
	DPI        = 150     // resolution of a page that fits MaxSide
	MaxStream  = 1 << 30 // all pages, bytes before compression (100 A4 pages are 650 MB)
	Timeout    = 60 * time.Second
	headerSize = 8
)

// Type is a file type that can be converted.
type Type string

// The types of the first version.
const (
	TypePDF  Type = "pdf"
	TypePNG  Type = "png"
	TypeJPEG Type = "jpeg"
	TypeGIF  Type = "gif"
	TypeWebP Type = "webp"
)

// Sniff returns the type of b from its content, "" when it cannot be converted. Readers accept
// a PDF header anywhere in the first 1024 bytes, so Sniff does too.
func Sniff(b []byte) Type {
	switch {
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		return TypePNG
	case bytes.HasPrefix(b, []byte("\xff\xd8\xff")):
		return TypeJPEG
	case bytes.HasPrefix(b, []byte("GIF87a")), bytes.HasPrefix(b, []byte("GIF89a")):
		return TypeGIF
	case len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP":
		return TypeWebP
	case bytes.Contains(b[:min(len(b), 1024)], []byte("%PDF-")):
		return TypePDF
	}
	return ""
}

// Status is how a conversion ended.
type Status uint8

// Statuses on the wire. Unknown values read as StatusFailed.
const (
	StatusOK          Status = 0
	StatusFailed      Status = 1 // damaged file, crash or limit of the container
	StatusUnsupported Status = 2
	StatusPassword    Status = 3 // the file needs a password
	StatusTooLarge    Status = 4 // file, page count or picture over the limits
)

// Page is one page: W*H pixels, three bytes each (RGB), rows from the top.
type Page struct {
	W, H int
	RGB  []byte
}

// Writer writes the uncompressed stream:
//
//	page   = width uint32, height uint32 (big endian), width*height*3 bytes RGB
//	stream = page* , 0 uint32, status uint8
type Writer struct{ w *bufio.Writer }

// NewWriter returns a Writer on w.
func NewWriter(w io.Writer) *Writer { return &Writer{bufio.NewWriterSize(w, 64<<10)} }

// Page writes the header of a w x h page and copies its pixels from rgb.
func (s *Writer) Page(w, h int, rgb io.Reader) error {
	if !validSize(w, h) {
		return fmt.Errorf("safecopy: page size %dx%d", w, h)
	}
	var b [headerSize]byte
	binary.BigEndian.PutUint32(b[:4], uint32(w)) //nolint:gosec // G115: validSize bounds it
	binary.BigEndian.PutUint32(b[4:], uint32(h)) //nolint:gosec // G115: validSize bounds it
	if _, err := s.w.Write(b[:]); err != nil {
		return err
	}
	_, err := io.CopyN(s.w, rgb, int64(w)*int64(h)*3)
	return err
}

// Close ends the stream with st.
func (s *Writer) Close(st Status) error {
	_, _ = s.w.Write([]byte{0, 0, 0, 0, byte(st)})
	return s.w.Flush()
}

func validSize(w, h int) bool { return w > 0 && h > 0 && w <= MaxSide && h <= MaxSide }

// ErrStream is a stream that breaks the format or its limits.
var ErrStream = errors.New("safecopy: invalid page stream")

// Read reads a deflate-compressed stream from an untrusted node and calls page for each page.
// The pixels are valid only during the call. Every size is checked before memory is used for
// it; anything after the end, or no end at all, is an error. A status other than StatusOK may
// follow pages: the caller must then drop them.
func Read(r io.Reader, page func(Page) error) (Status, error) { return read(r, MaxStream, page) }

func read(r io.Reader, limit int, page func(Page) error) (Status, error) {
	in := bufio.NewReader(r)
	z := flate.NewReader(in)
	defer z.Close()
	var buf []byte
	total := 0
	for n := 0; ; n++ {
		var b [headerSize]byte
		if _, err := io.ReadFull(z, b[:4]); err != nil {
			return StatusFailed, fmt.Errorf("%w: %w", ErrStream, err)
		}
		if binary.BigEndian.Uint32(b[:4]) == 0 {
			break
		}
		if _, err := io.ReadFull(z, b[4:]); err != nil {
			return StatusFailed, fmt.Errorf("%w: %w", ErrStream, err)
		}
		wu, hu := binary.BigEndian.Uint32(b[:4]), binary.BigEndian.Uint32(b[4:])
		if n >= MaxPages || wu > MaxSide || hu > MaxSide || hu == 0 {
			return StatusFailed, fmt.Errorf("%w: page %d of %dx%d", ErrStream, n+1, wu, hu)
		}
		w, h := int(wu), int(hu)
		size := w * h * 3
		if total += size; total > limit {
			return StatusFailed, fmt.Errorf("%w: more than %d bytes", ErrStream, limit)
		}
		if cap(buf) < size {
			buf = make([]byte, size)
		}
		buf = buf[:size]
		if _, err := io.ReadFull(z, buf); err != nil {
			return StatusFailed, fmt.Errorf("%w: %w", ErrStream, err)
		}
		if err := page(Page{W: w, H: h, RGB: buf}); err != nil {
			return StatusFailed, err
		}
	}
	var st [1]byte
	if _, err := io.ReadFull(z, st[:]); err != nil {
		return StatusFailed, fmt.Errorf("%w: %w", ErrStream, err)
	}
	if n, err := z.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		return StatusFailed, fmt.Errorf("%w: data after the end", ErrStream)
	}
	if _, err := in.ReadByte(); !errors.Is(err, io.EOF) {
		return StatusFailed, fmt.Errorf("%w: data after the end", ErrStream)
	}
	if s := Status(st[0]); s <= StatusTooLarge {
		return s, nil
	}
	return StatusFailed, nil
}
