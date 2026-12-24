package convert

import (
	"bytes"
	"encoding/binary"
)

// orientation returns the EXIF orientation (1 to 8) of a JPEG file, 1 when it has none. Phones
// store photos sideways and rely on it.
func orientation(b []byte) int {
	for p := 2; p+4 <= len(b) && b[p] == 0xff; {
		marker, n := b[p+1], int(binary.BigEndian.Uint16(b[p+2:]))
		if marker == 0xda || n < 2 || p+2+n > len(b) {
			break
		}
		if seg := b[p+4 : p+2+n]; marker == 0xe1 && bytes.HasPrefix(seg, []byte("Exif\x00\x00")) {
			return tiffOrientation(seg[6:])
		}
		p += 2 + n
	}
	return 1
}

func tiffOrientation(t []byte) int {
	if len(t) < 8 {
		return 1
	}
	var o binary.ByteOrder = binary.BigEndian
	if t[0] == 'I' {
		o = binary.LittleEndian
	}
	ifd := uint64(o.Uint32(t[4:]))
	if ifd+2 > uint64(len(t)) {
		return 1
	}
	for i := range uint64(o.Uint16(t[ifd:])) {
		e := ifd + 2 + i*12
		if e+12 > uint64(len(t)) {
			break
		}
		if o.Uint16(t[e:]) == 0x0112 {
			if v := o.Uint16(t[e+8:]); v >= 1 && v <= 8 {
				return int(v)
			}
			break
		}
	}
	return 1
}
