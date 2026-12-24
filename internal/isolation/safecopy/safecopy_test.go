package safecopy

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"testing"
)

func deflate(t testing.TB, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	z, _ := flate.NewWriter(&out, flate.BestSpeed)
	_, _ = z.Write(b)
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func header(w, h uint32) []byte {
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, w), h)
}

func TestRoundTrip(t *testing.T) {
	var raw bytes.Buffer
	w := NewWriter(&raw)
	want := []byte{1, 2, 3, 4, 5, 6}
	for range 2 {
		if err := w.Page(2, 1, bytes.NewReader(want)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(StatusOK); err != nil {
		t.Fatal(err)
	}
	pages := 0
	st, err := Read(bytes.NewReader(deflate(t, raw.Bytes())), func(p Page) error {
		pages++
		if p.W != 2 || p.H != 1 || !bytes.Equal(p.RGB, want) {
			t.Errorf("page %+v", p)
		}
		return nil
	})
	if err != nil || st != StatusOK || pages != 2 {
		t.Fatalf("status %d, %d pages, %v", st, pages, err)
	}
}

func TestReadRefuses(t *testing.T) {
	end := []byte{0, 0, 0, 0, 0}
	px := append(header(1, 1), 9, 9, 9)
	tests := []struct {
		name string
		in   []byte
	}{
		{"empty", nil},
		{"not deflate", []byte("%PDF-1.4 not a page stream")},
		{"no end", deflate(t, px)},
		{"no status", deflate(t, end[:4])},
		{"page cut short", deflate(t, append(header(2, 2), 1, 2, 3))},
		{"zero height", deflate(t, append(header(1, 0), end...))},
		{"too wide", deflate(t, append(header(MaxSide+1, 1), end...))},
		{"too high", deflate(t, append(header(1, MaxSide+1), end...))},
		{"huge", deflate(t, append(header(1<<31, 1<<31), end...))},
		{"too many pages", deflate(t, append(bytes.Repeat(px, MaxPages+1), end...))},
		{"data after the status", deflate(t, append(bytes.Clone(end), 'x'))},
		{"data after the stream", append(deflate(t, end), 'x')},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, err := Read(bytes.NewReader(tc.in), func(Page) error { return nil })
			if !errors.Is(err, ErrStream) || st == StatusOK {
				t.Fatalf("status %d, err %v", st, err)
			}
		})
	}
}

// A small message that inflates to pages without end stops at the total.
func TestReadBomb(t *testing.T) {
	page := append(header(MaxSide, MaxSide), make([]byte, MaxSide*MaxSide*3)...)
	var in bytes.Buffer
	z, _ := flate.NewWriter(&in, flate.BestSpeed)
	for range 4 {
		_, _ = z.Write(page)
	}
	_ = z.Close()
	if in.Len() > 1<<20 {
		t.Fatalf("the bomb is %d bytes long", in.Len())
	}
	n := 0
	_, err := read(&in, 2*len(page), func(Page) error { n++; return nil })
	if !errors.Is(err, ErrStream) || n != 2 {
		t.Fatalf("%d pages accepted, err %v", n, err)
	}
}

func TestReadStatus(t *testing.T) {
	for in, want := range map[byte]Status{0: StatusOK, 3: StatusPassword, 4: StatusTooLarge, 5: StatusFailed, 255: StatusFailed} {
		st, err := Read(bytes.NewReader(deflate(t, []byte{0, 0, 0, 0, in})), nil)
		if err != nil || st != want {
			t.Errorf("status byte %d: %d, %v; want %d", in, st, err, want)
		}
	}
}

func TestWriterRefusesSizes(t *testing.T) {
	for _, s := range [][2]int{{0, 1}, {1, 0}, {-1, 1}, {MaxSide + 1, 1}} {
		if NewWriter(&bytes.Buffer{}).Page(s[0], s[1], &bytes.Buffer{}) == nil {
			t.Errorf("size %v accepted", s)
		}
	}
}

func TestSniff(t *testing.T) {
	tests := []struct {
		in   string
		want Type
	}{
		{"%PDF-1.7\n", TypePDF},
		{"junk before\n%PDF-1.4", TypePDF},
		{string(make([]byte, 1100)) + "%PDF-1.4", ""},
		{"\x89PNG\r\n\x1a\nrest", TypePNG},
		{"\xff\xd8\xff\xe0", TypeJPEG},
		{"GIF89a", TypeGIF},
		{"RIFF\x00\x00\x00\x00WEBPVP8 ", TypeWebP},
		{"RIFF\x00\x00\x00\x00WAVE", ""},
		{"MZ\x90\x00", ""},
		{"PK\x03\x04", ""},
		{"", ""},
	}
	for _, tc := range tests {
		if got := Sniff([]byte(tc.in)); got != tc.want {
			t.Errorf("Sniff(%.20q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func FuzzRead(f *testing.F) {
	f.Add(deflate(f, append(append(header(1, 1), 1, 2, 3), 0, 0, 0, 0, 0)))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		n := 0
		_, _ = Read(bytes.NewReader(b), func(p Page) error {
			if n++; n > MaxPages || len(p.RGB) != p.W*p.H*3 || p.W > MaxSide || p.H > MaxSide {
				t.Fatalf("page %d %dx%d with %d bytes", n, p.W, p.H, len(p.RGB))
			}
			return nil
		})
	})
}
