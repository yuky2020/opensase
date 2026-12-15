package peek

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/yuky2020/opensase/pkg/peek/peektest"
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

func TestQUICPeek(t *testing.T) {
	ch := peektest.ClientHello(t, "Video.Example.COM")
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
			return []step{{peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(0, ch), true), Found, "video.example.com"}}
		}},
		{"single packet v2", func() []step {
			return []step{{peektest.SealInitial(t, quicV2, dcid, 0, peektest.CryptoFrame(0, ch), true), Found, "video.example.com"}}
		}},
		{"split over two packets", func() []step {
			return []step{
				{peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(0, ch[:half]), true), NeedMore, ""},
				{peektest.SealInitial(t, quicV1, dcid, 1, peektest.CryptoFrame(half, ch[half:]), true), Found, "video.example.com"},
			}
		}},
		{"out of order frames, with PING and PADDING", func() []step {
			f := append([]byte{0x01}, peektest.CryptoFrame(half, ch[half:])...)
			f = append(f, 0, 0, 0)
			f = append(f, peektest.CryptoFrame(0, ch[:half])...)
			return []step{{peektest.SealInitial(t, quicV1, dcid, 0, f, true), Found, "video.example.com"}}
		}},
		{"second packet arrives first", func() []step {
			return []step{
				{peektest.SealInitial(t, quicV1, dcid, 1, peektest.CryptoFrame(half, ch[half:]), true), NeedMore, ""},
				{peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(0, ch[:half]), true), Found, "video.example.com"},
			}
		}},
		{"coalesced packets in one datagram", func() []step {
			a := peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(0, ch[:half]), false)
			b := peektest.SealInitial(t, quicV1, dcid, 1, peektest.CryptoFrame(half, ch[half:]), true) // the datagram is padded
			return []step{{append(a, b...), Found, "video.example.com"}}
		}},
		{"ack frame in a later Initial", func() []step {
			ack := []byte{0x02, 0x00, 0x00, 0x00, 0x00} // largest 0, delay 0, 0 ranges, first range 0
			return []step{
				{peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(0, ch[:half]), true), NeedMore, ""},
				{peektest.SealInitial(t, quicV1, dcid, 1, append(ack, peektest.CryptoFrame(half, ch[half:])...), true), Found, "video.example.com"},
			}
		}},
		{"fourth packet", func() []step {
			q := len(ch) / 4
			return []step{
				{peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(0, ch[:q]), true), NeedMore, ""},
				{peektest.SealInitial(t, quicV1, dcid, 1, peektest.CryptoFrame(q, ch[q:2*q]), true), NeedMore, ""},
				{peektest.SealInitial(t, quicV1, dcid, 2, peektest.CryptoFrame(2*q, ch[2*q:3*q]), true), NeedMore, ""},
				{peektest.SealInitial(t, quicV1, dcid, 3, peektest.CryptoFrame(3*q, ch[3*q:]), true), NotApplicable, ""},
			}
		}},
		{"retry", func() []step {
			p := peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(0, ch), true)
			p[0] = 0xf0 // long header, type Retry (v1)
			return []step{{p, NotApplicable, ""}}
		}},
		{"version negotiation", func() []step {
			p := peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(0, ch), true)
			copy(p[1:5], []byte{0, 0, 0, 0})
			return []step{{p, NotApplicable, ""}}
		}},
		{"unknown version", func() []step {
			p := peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(0, ch), true)
			copy(p[1:5], []byte{0xff, 0, 0, 0x1d})
			return []step{{p, NotApplicable, ""}}
		}},
		{"short header", func() []step {
			return []step{{append([]byte{0x40}, bytes.Repeat([]byte{7}, 1200)...), NotApplicable, ""}}
		}},
		{"truncated", func() []step {
			p := peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(0, ch), true)
			return []step{{p[:300], NotApplicable, ""}}
		}},
		{"corrupted ciphertext", func() []step {
			p := peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(0, ch), true)
			p[len(p)-20] ^= 1
			return []step{{p, NotApplicable, ""}}
		}},
		{"garbage", func() []step {
			return []step{{bytes.Repeat([]byte{0xc3}, 1300), NotApplicable, ""}}
		}},
		{"empty", func() []step { return []step{{nil, NotApplicable, ""}} }},
		{"crypto data beyond the limit", func() []step {
			return []step{{peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(maxQUICCrypto, []byte{1}), true), NotApplicable, ""}}
		}},
		{"Initial in a datagram under 1200 bytes", func() []step {
			return []step{{peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(0, ch[:200]), false), NotApplicable, ""}}
		}},
		{"crypto offset far past the data received", func() []step {
			return []step{{peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(4000, []byte{1}), true), NotApplicable, ""}}
		}},
		{"ClientHello that never completes", func() []step {
			hs := append([]byte{0xe0, 0, 0, 0, 1, 8}, dcid...)
			hs = append(hs, 0, 0x44, 0x00)
			hs = append(hs, bytes.Repeat([]byte{0x55}, 0x400)...)
			return []step{
				{peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(100, []byte("tail")), true), NeedMore, ""},
				{hs, NeedMore, ""},
				{hs, NeedMore, ""},
				{hs, NotApplicable, ""},
			}
		}},
		{"stream frame in an Initial", func() []step {
			return []step{{peektest.SealInitial(t, quicV1, dcid, 0, []byte{0x08, 0x00, 0x01, 'x'}, true), NotApplicable, ""}}
		}},
		{"not a ClientHello", func() []step {
			sh := append([]byte{2}, ch[1:]...) // ServerHello type
			return []step{{peektest.SealInitial(t, quicV1, dcid, 0, peektest.CryptoFrame(0, sh), true), NotApplicable, ""}}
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
	ch := peektest.ClientHello(f, "fuzz.example")
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	half := len(ch) / 2
	f.Add(peektest.SealInitial(f, quicV1, dcid, 0, peektest.CryptoFrame(0, ch), true), []byte(nil))
	f.Add(peektest.SealInitial(f, quicV1, dcid, 0, peektest.CryptoFrame(0, ch[:half]), true), peektest.SealInitial(f, quicV1, dcid, 1, peektest.CryptoFrame(half, ch[half:]), true))
	f.Add(peektest.SealInitial(f, quicV2, dcid, 0, peektest.CryptoFrame(0, ch), false), []byte{0xc0})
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
