package peek

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"
	"time"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestQUICInitialKeys checks the key derivation against RFC 9001 Appendix A.1 (v1) and
// RFC 9369 Appendix A.1 (v2), and header protection against RFC 9001 Appendix A.2.
func TestQUICInitialKeys(t *testing.T) {
	dcid := unhex(t, "8394c8f03e515708")
	for _, tc := range []struct {
		version     uint32
		key, iv, hp string
	}{
		{quicV1, "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"},
		{quicV2, "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9"},
	} {
		k, err := initialKeys(tc.version, dcid)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(k.key) != tc.key || hex.EncodeToString(k.iv) != tc.iv || hex.EncodeToString(k.hp) != tc.hp {
			t.Errorf("version %#x: key %x iv %x hp %x", tc.version, k.key, k.iv, k.hp)
		}
	}
	k, _ := initialKeys(quicV1, dcid)
	mask := k.mask(unhex(t, "d1b1c98dd7689fb8ec11d242b123dc9b"))
	if hex.EncodeToString(mask[:5]) != "437b9aec36" {
		t.Errorf("header protection mask %x", mask[:5])
	}
}

// realClientHello is the handshake message (type, length, body) of a crypto/tls ClientHello
// for name, with a post-quantum key share (about 1.3 KiB, more than one QUIC packet).
func realClientHello(t testing.TB, name string) []byte {
	t.Helper()
	c, s := net.Pipe()
	defer s.Close()
	go func() {
		_ = tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true, //nolint:gosec // only the ClientHello is captured
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}).Handshake()
		_ = c.Close()
	}()
	var out []byte
	buf := make([]byte, 4096)
	_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		n, err := s.Read(buf)
		out = append(out, buf[:n]...)
		if _, _, r := Host(out); err != nil || r != NeedMore {
			break
		}
	}
	// Strip the TLS record headers (one record for this size).
	if len(out) < 5 || out[0] != 0x16 {
		t.Fatalf("no ClientHello record")
	}
	return out[5:]
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	}
	panic("varint too large for the test")
}

func cryptoFrame(off int, data []byte) []byte {
	f := []byte{0x06}
	f = appendVarint(f, uint64(off))
	f = appendVarint(f, uint64(len(data)))
	return append(f, data...)
}

// sealInitial builds a protected client Initial packet (RFC 9001 section 5) carrying frames,
// padded to at least 1200 bytes when pad is set.
func sealInitial(t testing.TB, version uint32, dcid []byte, pn uint32, frames []byte, pad bool) []byte {
	t.Helper()
	k, err := initialKeys(version, dcid)
	if err != nil {
		t.Fatal(err)
	}
	typ := byte(0)
	if version == quicV2 {
		typ = 1
	}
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
	block, _ := aes.NewCipher(k.key)
	aead, _ := cipher.NewGCM(block)
	nonce := append([]byte(nil), k.iv...)
	for i := range 4 {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	pkt := aead.Seal(append([]byte(nil), hdr...), nonce, payload, hdr)
	mask := k.mask(pkt[pnOff+4 : pnOff+4+16])
	pkt[0] ^= mask[0] & 0x0f
	for i := range pnLen {
		pkt[pnOff+i] ^= mask[1+i]
	}
	return pkt
}

func TestQUICPeek(t *testing.T) {
	ch := realClientHello(t, "Video.Example.COM")
	if len(ch) < 1100 {
		t.Fatalf("ClientHello of %d bytes: too small to split", len(ch))
	}
	dcid := unhex(t, "8394c8f03e515708")
	half := len(ch) / 2
	type step struct {
		dgram []byte
		want  Result
		sni   string
	}
	tests := []struct {
		name  string
		steps func() []step
	}{
		{"single packet v1", func() []step {
			return []step{{sealInitial(t, quicV1, dcid, 0, cryptoFrame(0, ch), true), Found, "video.example.com"}}
		}},
		{"single packet v2", func() []step {
			return []step{{sealInitial(t, quicV2, dcid, 0, cryptoFrame(0, ch), true), Found, "video.example.com"}}
		}},
		{"split over two packets", func() []step {
			return []step{
				{sealInitial(t, quicV1, dcid, 0, cryptoFrame(0, ch[:half]), true), NeedMore, ""},
				{sealInitial(t, quicV1, dcid, 1, cryptoFrame(half, ch[half:]), true), Found, "video.example.com"},
			}
		}},
		{"out of order frames, with PING and PADDING", func() []step {
			f := append([]byte{0x01}, cryptoFrame(half, ch[half:])...)
			f = append(f, 0, 0, 0)
			f = append(f, cryptoFrame(0, ch[:half])...)
			return []step{{sealInitial(t, quicV1, dcid, 0, f, true), Found, "video.example.com"}}
		}},
		{"second packet arrives first", func() []step {
			return []step{
				{sealInitial(t, quicV1, dcid, 1, cryptoFrame(half, ch[half:]), true), NeedMore, ""},
				{sealInitial(t, quicV1, dcid, 0, cryptoFrame(0, ch[:half]), true), Found, "video.example.com"},
			}
		}},
		{"coalesced packets in one datagram", func() []step {
			a := sealInitial(t, quicV1, dcid, 0, cryptoFrame(0, ch[:half]), false)
			b := sealInitial(t, quicV1, dcid, 1, cryptoFrame(half, ch[half:]), false)
			return []step{{append(a, b...), Found, "video.example.com"}}
		}},
		{"ack frame in a later Initial", func() []step {
			ack := []byte{0x02, 0x00, 0x00, 0x00, 0x00} // largest 0, delay 0, 0 ranges, first range 0
			return []step{
				{sealInitial(t, quicV1, dcid, 0, cryptoFrame(0, ch[:half]), true), NeedMore, ""},
				{sealInitial(t, quicV1, dcid, 1, append(ack, cryptoFrame(half, ch[half:])...), true), Found, "video.example.com"},
			}
		}},
		{"fourth packet", func() []step {
			q := len(ch) / 4
			return []step{
				{sealInitial(t, quicV1, dcid, 0, cryptoFrame(0, ch[:q]), true), NeedMore, ""},
				{sealInitial(t, quicV1, dcid, 1, cryptoFrame(q, ch[q:2*q]), true), NeedMore, ""},
				{sealInitial(t, quicV1, dcid, 2, cryptoFrame(2*q, ch[2*q:3*q]), true), NeedMore, ""},
				{sealInitial(t, quicV1, dcid, 3, cryptoFrame(3*q, ch[3*q:]), true), NotApplicable, ""},
			}
		}},
		{"retry", func() []step {
			p := sealInitial(t, quicV1, dcid, 0, cryptoFrame(0, ch), true)
			p[0] = 0xf0 // long header, type Retry (v1)
			return []step{{p, NotApplicable, ""}}
		}},
		{"version negotiation", func() []step {
			p := sealInitial(t, quicV1, dcid, 0, cryptoFrame(0, ch), true)
			copy(p[1:5], []byte{0, 0, 0, 0})
			return []step{{p, NotApplicable, ""}}
		}},
		{"unknown version", func() []step {
			p := sealInitial(t, quicV1, dcid, 0, cryptoFrame(0, ch), true)
			copy(p[1:5], []byte{0xff, 0, 0, 0x1d})
			return []step{{p, NotApplicable, ""}}
		}},
		{"short header", func() []step {
			return []step{{append([]byte{0x40}, bytes.Repeat([]byte{7}, 1200)...), NotApplicable, ""}}
		}},
		{"truncated", func() []step {
			p := sealInitial(t, quicV1, dcid, 0, cryptoFrame(0, ch), true)
			return []step{{p[:300], NotApplicable, ""}}
		}},
		{"corrupted ciphertext", func() []step {
			p := sealInitial(t, quicV1, dcid, 0, cryptoFrame(0, ch), true)
			p[len(p)-20] ^= 1
			return []step{{p, NotApplicable, ""}}
		}},
		{"garbage", func() []step {
			return []step{{bytes.Repeat([]byte{0xc3}, 1300), NotApplicable, ""}}
		}},
		{"empty", func() []step { return []step{{nil, NotApplicable, ""}} }},
		{"crypto data beyond the limit", func() []step {
			return []step{{sealInitial(t, quicV1, dcid, 0, cryptoFrame(maxQUICCrypto, []byte{1}), true), NotApplicable, ""}}
		}},
		{"stream frame in an Initial", func() []step {
			return []step{{sealInitial(t, quicV1, dcid, 0, []byte{0x08, 0x00, 0x01, 'x'}, true), NotApplicable, ""}}
		}},
		{"not a ClientHello", func() []step {
			sh := append([]byte{2}, ch[1:]...) // ServerHello type
			return []step{{sealInitial(t, quicV1, dcid, 0, cryptoFrame(0, sh), true), NotApplicable, ""}}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var q QUICPeek
			for i, s := range tc.steps() {
				sni, r := q.Add(s.dgram)
				if r != s.want || sni != s.sni {
					t.Fatalf("step %d: %q %v, want %q %v", i, sni, r, s.sni, s.want)
				}
			}
			// A finished peek keeps its answer.
			if _, r := q.Add(nil); tc.steps()[len(tc.steps())-1].want != NeedMore && r == NeedMore {
				t.Error("finished peek asks for more")
			}
		})
	}
}

func FuzzQUICPeek(f *testing.F) {
	ch := realClientHello(f, "fuzz.example")
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	half := len(ch) / 2
	f.Add(sealInitial(f, quicV1, dcid, 0, cryptoFrame(0, ch), true), []byte(nil))
	f.Add(sealInitial(f, quicV1, dcid, 0, cryptoFrame(0, ch[:half]), true), sealInitial(f, quicV1, dcid, 1, cryptoFrame(half, ch[half:]), true))
	f.Add(sealInitial(f, quicV2, dcid, 0, cryptoFrame(0, ch), false), []byte{0xc0})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		var q QUICPeek
		sni, r := q.Add(a)
		if r == NeedMore {
			sni, r = q.Add(b)
		}
		if r != Found && sni != "" {
			t.Fatalf("sni %q with result %v", sni, r)
		}
		if len(q.buf) > maxQUICCrypto {
			t.Fatalf("buffered %d bytes", len(q.buf))
		}
	})
}
