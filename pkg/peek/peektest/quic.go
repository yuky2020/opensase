// Package peektest builds client QUIC Initial packets for tests (RFC 9001, RFC 9369). It
// derives the keys on its own, so tests that use it also cross-check package peek.
package peektest

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// QUIC versions.
const (
	V1 = 0x00000001
	V2 = 0x6b3343cf
)

var (
	saltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// ClientHello returns the handshake message (type, length, body) of a crypto/tls ClientHello
// for name with a post-quantum key share (about 1.3 KiB).
func ClientHello(tb testing.TB, name string) []byte {
	tb.Helper()
	c, s := net.Pipe()
	defer s.Close()
	go func() {
		_ = tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true, //nolint:gosec // only the ClientHello is captured
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}).HandshakeContext(context.Background())
		_ = c.Close()
	}()
	var out []byte
	buf := make([]byte, 4096)
	_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		n, err := s.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			break
		}
		if len(out) >= 5 && len(out) >= 5+recLen(out) {
			break
		}
	}
	if len(out) < 9 || out[0] != 0x16 || out[5] != 1 {
		tb.Fatal("no ClientHello record")
	}
	return out[5 : 5+recLen(out)]
}

// recLen is the length field of the TLS record header at the start of b.
func recLen(b []byte) int { return int(b[3])<<8 | int(b[4]) }

// AppendVarint appends a QUIC variable-length integer.
func AppendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	}
	panic("peektest: varint too large")
}

// CryptoFrame is a CRYPTO frame carrying data at offset off.
func CryptoFrame(off int, data []byte) []byte {
	f := []byte{0x06}
	f = AppendVarint(f, uint64(off))
	f = AppendVarint(f, uint64(len(data)))
	return append(f, data...)
}

func expandLabel(tb testing.TB, secret []byte, label string, n int) []byte {
	full := "tls13 " + label
	info := append([]byte{byte(n >> 8), byte(n), byte(len(full))}, full...)
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), n)
	if err != nil {
		tb.Fatal(err)
	}
	return out
}

// SealInitial builds a protected client Initial packet carrying frames, padded so the
// packet is at least 1200 bytes when pad is set.
func SealInitial(tb testing.TB, version uint32, dcid []byte, pn uint32, frames []byte, pad bool) []byte {
	tb.Helper()
	salt, pfx, typ := saltV1, "quic ", byte(0)
	if version == V2 {
		salt, pfx, typ = saltV2, "quicv2 ", 1
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		tb.Fatal(err)
	}
	client := expandLabel(tb, initial, "client in", 32)
	key, iv, hp := expandLabel(tb, client, pfx+"key", 16), expandLabel(tb, client, pfx+"iv", 12), expandLabel(tb, client, pfx+"hp", 16)
	const pnLen = 4
	hdr := []byte{0xc0 | typ<<4 | (pnLen - 1)}
	hdr = binary.BigEndian.AppendUint32(hdr, version)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 4, 1, 2, 3, 4) // SCID
	hdr = append(hdr, 0)             // token length
	payload := append([]byte(nil), frames...)
	if pad {
		for len(hdr)+2+pnLen+len(payload)+16 < 1200 {
			payload = append(payload, 0)
		}
	}
	for len(payload) < 4 { // room for the header protection sample
		payload = append(payload, 0)
	}
	length := pnLen + len(payload) + 16
	hdr = append(hdr, byte(length>>8)|0x40, byte(length))
	pnOff := len(hdr)
	hdr = binary.BigEndian.AppendUint32(hdr, pn)
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	nonce := append([]byte(nil), iv...)
	for i := range 4 {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	pkt := aead.Seal(append([]byte(nil), hdr...), nonce, payload, hdr)
	hpb, _ := aes.NewCipher(hp)
	mask := make([]byte, 16)
	hpb.Encrypt(mask, pkt[pnOff+4:pnOff+4+16])
	pkt[0] ^= mask[0] & 0x0f
	for i := range pnLen {
		pkt[pnOff+i] ^= mask[1+i]
	}
	return pkt
}
