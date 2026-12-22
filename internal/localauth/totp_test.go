package localauth

import (
	"testing"
	"time"
)

var rfcSecret = []byte("12345678901234567890")

// TestTOTPRFC6238 uses the SHA-1 vectors of RFC 6238 appendix B, last 6 digits.
func TestTOTPRFC6238(t *testing.T) {
	for _, tc := range []struct {
		unix int64
		want string
	}{
		{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"},
		{1234567890, "005924"}, {2000000000, "279037"}, {20000000000, "353130"},
	} {
		if got := TOTPCode(rfcSecret, tc.unix/30); got != tc.want {
			t.Errorf("T=%d: %s, want %s", tc.unix, got, tc.want)
		}
	}
}

func TestTOTPWindow(t *testing.T) {
	now := time.Unix(1111111111, 0)
	step := now.Unix() / 30
	for _, tc := range []struct {
		name     string
		code     string
		lastStep int64
		ok       bool
		want     int64
	}{
		{"current", TOTPCode(rfcSecret, step), 0, true, step},
		{"previous", TOTPCode(rfcSecret, step-1), 0, true, step - 1},
		{"next", TOTPCode(rfcSecret, step+1), 0, true, step + 1},
		{"two back", TOTPCode(rfcSecret, step-2), 0, false, 0},
		{"two ahead", TOTPCode(rfcSecret, step+2), 0, false, 0},
		{"replayed", TOTPCode(rfcSecret, step), step, false, 0},
		{"older than last", TOTPCode(rfcSecret, step-1), step, false, 0},
		{"after last", TOTPCode(rfcSecret, step+1), step, true, step + 1},
		{"five digits", TOTPCode(rfcSecret, step)[1:], 0, false, 0},
		{"letters", "12a456", 0, false, 0},
		{"seven digits", TOTPCode(rfcSecret, step) + "0", 0, false, 0},
		{"empty", "", 0, false, 0},
	} {
		got, ok := VerifyTOTP(rfcSecret, tc.code, now, tc.lastStep)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("%s: (%d, %v), want (%d, %v)", tc.name, got, ok, tc.want, tc.ok)
		}
	}
	if _, ok := VerifyTOTP(nil, "000000", now, 0); ok {
		t.Error("empty secret accepted")
	}
}

func TestNewTOTPSecret(t *testing.T) {
	a, err := NewTOTPSecret()
	b, _ := NewTOTPSecret()
	if err != nil || len(a) != 20 || string(a) == string(b) {
		t.Fatalf("secret %x %x %v", a, b, err)
	}
}

func TestTOTPURI(t *testing.T) {
	got := TOTPURI(rfcSecret, "OpenSASE (acme)", "ana@acme.example")
	want := "otpauth://totp/OpenSASE%20%28acme%29:ana@acme.example?algorithm=SHA1&digits=6&issuer=OpenSASE+%28acme%29&period=30&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if got != want {
		t.Errorf("URI\n got %s\nwant %s", got, want)
	}
}
