package localauth

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

// FuzzParseHash checks that parseHash rejects malformed encodings cleanly and
// round-trips valid ones through their canonical form.
func FuzzParseHash(f *testing.F) {
	saltText := b64.EncodeToString(make([]byte, saltLen))
	keyText := b64.EncodeToString(make([]byte, keyLen))
	key31 := b64.EncodeToString(make([]byte, 31))
	key33 := b64.EncodeToString(make([]byte, 33))

	for _, seed := range []string{
		scheme + "$600000$" + saltText + "$" + keyText,
		scheme + "$1$" + saltText + "$" + keyText,
		scheme + "$0$" + saltText + "$" + keyText,
		scheme + "$-1$" + saltText + "$" + keyText,
		scheme + "$+1$" + saltText + "$" + keyText,
		scheme + "$5000000$" + saltText + "$" + keyText,
		scheme + "$5000001$" + saltText + "$" + keyText,
		scheme + "$99999999999999999999$" + saltText + "$" + keyText,
		scheme + "$abc$" + saltText + "$" + keyText,
		"bcrypt$600000$" + saltText + "$" + keyText,
		scheme + "$600000$$" + keyText,
		scheme + "$600000$!!$" + keyText,
		scheme + "$600000$" + saltText + "$",
		scheme + "$600000$" + saltText + "$" + key31,
		scheme + "$600000$" + saltText + "$" + key33,
		scheme + "$600000$" + saltText[:4] + "\n" + saltText[4:] + "$" + keyText,
		scheme + "$600000$" + saltText + "$" + keyText + "$x",
		scheme,
		"",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, encoded string) {
		iter, salt, want, ok := parseHash(encoded)
		if !ok {
			if iter != 0 || salt != nil || want != nil {
				t.Fatalf("parseHash(%q) = (%d, %q, %q, false), want (0, nil, nil, false)", encoded, iter, salt, want)
			}
			if CheckPassword(encoded, "correct horse battery") {
				t.Fatalf("CheckPassword(%q, %q) = true, want false", encoded, "correct horse battery")
			}
			return
		}

		if iter < 1 || iter > maxIter {
			t.Fatalf("parseHash(%q): iter = %d, want in [1, %d]", encoded, iter, maxIter)
		}
		if len(salt) == 0 {
			t.Fatalf("parseHash(%q): empty salt", encoded)
		}
		if len(want) != keyLen {
			t.Fatalf("parseHash(%q): len(want) = %d, want %d", encoded, len(want), keyLen)
		}
		if strings.Count(encoded, "$") != 3 {
			t.Fatalf("parseHash(%q): dollar count = %d, want 3", encoded, strings.Count(encoded, "$"))
		}
		if !strings.HasPrefix(encoded, scheme+"$") {
			t.Fatalf("parseHash(%q): missing prefix %q", encoded, scheme+"$")
		}

		canon := scheme + "$" + strconv.Itoa(iter) + "$" + b64.EncodeToString(salt) + "$" + b64.EncodeToString(want)
		iter2, salt2, want2, ok2 := parseHash(canon)
		if !ok2 || iter2 != iter || !bytes.Equal(salt2, salt) || !bytes.Equal(want2, want) {
			t.Fatalf("parseHash(%q) canonical %q = (%d, %q, %q, %v), want (%d, %q, %q, true)", encoded, canon, iter2, salt2, want2, ok2, iter, salt, want)
		}
	})
}

// FuzzCheckPassword checks that CheckPassword accepts the matching password,
// matches derived-key equality for any other password, and rejects any
// single-bit flip in the stored key.
func FuzzCheckPassword(f *testing.F) {
	longPW := strings.Repeat("a", 65)
	longPWNull := longPW + "\x00"

	f.Add("", "nonempty", []byte("0123456789abcdef"), uint8(0), uint16(0))
	f.Add("pässwörd🔑", "password🔑", []byte("saltsaltsaltsalt"), uint8(3), uint16(7))
	f.Add(longPW, longPWNull, []byte("0123456789abcdef"), uint8(2), uint16(128))
	f.Add("a", "a\x00", []byte("0123456789abcdef"), uint8(1), uint16(255))
	f.Add("correct horse battery", "correct horse batterY", []byte("s"), uint8(15), uint16(42))

	f.Fuzz(func(t *testing.T, pw, other string, salt []byte, iter uint8, flip uint16) {
		if len(salt) == 0 {
			return
		}
		rounds := int(iter)%16 + 1
		dk, err := pbkdf2.Key(sha256.New, pw, salt, rounds, keyLen)
		if err != nil {
			t.Skip(err)
		}

		prefix := scheme + "$" + strconv.Itoa(rounds) + "$" + b64.EncodeToString(salt) + "$"
		encoded := prefix + b64.EncodeToString(dk)
		if !CheckPassword(encoded, pw) {
			t.Fatalf("CheckPassword(%q, %q) = false, want true (salt=%q, rounds=%d)", encoded, pw, salt, rounds)
		}

		otherKey, err := pbkdf2.Key(sha256.New, other, salt, rounds, keyLen)
		if err != nil {
			t.Skip(err)
		}
		// HMAC zero-pads short keys, so "a" and "a\x00" derive the same key;
		// compare derived keys rather than password strings.
		wantMatch := bytes.Equal(dk, otherKey)
		if got := CheckPassword(encoded, other); got != wantMatch {
			t.Fatalf("CheckPassword(%q, %q) = %v, want %v (pw=%q, salt=%q, rounds=%d)", encoded, other, got, wantMatch, pw, salt, rounds)
		}

		const keyBits = keyLen * 8
		flipped := bytes.Clone(dk)
		bit := int(flip) % keyBits
		byteIdx := bit / 8
		bitIdx := bit % 8
		flipped[byteIdx] ^= 1 << bitIdx
		bad := prefix + b64.EncodeToString(flipped)
		if CheckPassword(bad, pw) {
			t.Fatalf("CheckPassword(%q, %q) = true after flipping bit %d (salt=%q, rounds=%d)", bad, pw, bit, salt, rounds)
		}
	})
}

// FuzzVerifyTOTP checks VerifyTOTP against a reference step-window check,
// verifies replay protection, and tests generated codes across the window.
func FuzzVerifyTOTP(f *testing.F) {
	f.Add(rfcSecret, "287082", int64(59), int64(0))
	f.Add(rfcSecret, "081804", int64(1111111109), int64(0))
	f.Add(rfcSecret, "005924", int64(1234567890), int64(0))
	f.Add(rfcSecret, "081804", int64(1111111109), int64(1111111109/30))
	f.Add([]byte(nil), "000000", int64(59), int64(0))
	f.Add(rfcSecret, "12a456", int64(59), int64(0))
	f.Add(rfcSecret, "28708", int64(59), int64(0))
	f.Add(rfcSecret, "2870820", int64(59), int64(0))
	f.Add(rfcSecret, "２８７０８２", int64(59), int64(0))
	f.Add(rfcSecret, "287082", int64(0), int64(0))
	f.Add(rfcSecret, "287082", int64(-1), int64(-2))
	f.Add(rfcSecret, "000000", int64(math.MaxInt64), int64(0))
	f.Add(rfcSecret, "000000", int64(math.MinInt64), int64(math.MinInt64))

	f.Fuzz(func(t *testing.T, secret []byte, code string, unix, lastStep int64) {
		now := time.Unix(unix, 0)
		got, ok := VerifyTOTP(secret, code, now, lastStep)

		cur := unix / totpPeriod
		var wantStep int64
		var wantOK bool
		if len(secret) > 0 {
			for step := cur - 1; step <= cur+1; step++ {
				if step > lastStep && TOTPCode(secret, step) == code {
					wantStep, wantOK = step, true
					break
				}
			}
		}
		if ok != wantOK || got != wantStep {
			t.Fatalf("VerifyTOTP(%q, %q, %d, %d) = (%d, %v), want (%d, %v)", secret, code, unix, lastStep, got, ok, wantStep, wantOK)
		}

		if ok {
			if replayStep, replayOK := VerifyTOTP(secret, code, now, got); replayOK && replayStep <= got {
				t.Fatalf("replay VerifyTOTP(%q, %q, %d, %d) = (%d, %v), want step > %d or false", secret, code, unix, got, replayStep, replayOK, got)
			}
		}

		if len(secret) > 0 {
			for step := cur - 1; step <= cur+1; step++ {
				c := TOTPCode(secret, step)
				if len(c) != totpDigits {
					t.Fatalf("TOTPCode(%q, %d) = %q, want length %d", secret, step, c, totpDigits)
				}
				for i := 0; i < len(c); i++ {
					if c[i] < '0' || c[i] > '9' {
						t.Fatalf("TOTPCode(%q, %d) = %q, non-digit byte %q", secret, step, c, c[i])
					}
				}
				gotStep, gotOK := VerifyTOTP(secret, c, now, step-1)
				if !gotOK || gotStep < step {
					t.Fatalf("VerifyTOTP(%q, %q, %d, %d) = (%d, %v), want ok with step >= %d", secret, c, unix, step-1, gotStep, gotOK, step)
				}
				if refStep, refOK := VerifyTOTP(secret, c, now, cur+1); refOK || refStep != 0 {
					t.Fatalf("VerifyTOTP(%q, %q, %d, %d) = (%d, %v), want (0, false)", secret, c, unix, cur+1, refStep, refOK)
				}
			}
		}
	})
}
