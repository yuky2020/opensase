package wgtls

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

// FuzzReadFrame feeds arbitrary streams to ReadFrame: it must never return more bytes than
// the frame header announces, never a zero-length frame, and every frame it returns must
// re-encode to the bytes it consumed.
func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{0, 1, 0xaa})
	f.Add([]byte{0, 0})
	f.Add([]byte{0xff, 0xff})
	f.Add([]byte{0, 3, 1, 2})
	f.Fuzz(func(t *testing.T, in []byte) {
		r := bytes.NewReader(in)
		buf := make([]byte, MaxFrame)
		consumed := 0
		for {
			n, err := ReadFrame(r, buf)
			if err != nil {
				if errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && consumed != len(in) {
					t.Fatalf("io.EOF with %d of %d bytes consumed", consumed, len(in))
				}
				if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, ErrFrameSize) {
					t.Fatalf("unexpected error %v", err)
				}
				return
			}
			if n == 0 || n > MaxFrame {
				t.Fatalf("frame length %d", n)
			}
			var b bytes.Buffer
			if err := WriteFrames(&b, [][]byte{buf[:n]}); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(b.Bytes(), in[consumed:consumed+2+n]) {
				t.Fatal("re-encoded frame differs from input")
			}
			consumed += 2 + n
		}
	})
}
