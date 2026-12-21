package localauth

import (
	"strings"
	"testing"
)

func TestPasswordRoundTrip(t *testing.T) {
	enc, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "pbkdf2-sha256$600000$") || strings.Contains(enc, "correct") {
		t.Fatalf("encoding %q", enc)
	}
	if !CheckPassword(enc, "correct horse battery") {
		t.Error("right password refused")
	}
	if CheckPassword(enc, "correct horse batterY") {
		t.Error("wrong password accepted")
	}
	other, _ := HashPassword("correct horse battery")
	if other == enc {
		t.Error("same salt twice")
	}
}

func TestCheckPasswordMalformed(t *testing.T) {
	good, _ := HashPassword("correct horse battery")
	parts := strings.Split(good, "$")
	for _, enc := range []string{
		"",
		"pbkdf2-sha256",
		"bcrypt$600000$" + parts[2] + "$" + parts[3],
		"pbkdf2-sha256$abc$" + parts[2] + "$" + parts[3],
		"pbkdf2-sha256$0$" + parts[2] + "$" + parts[3],
		"pbkdf2-sha256$99999999$" + parts[2] + "$" + parts[3],
		"pbkdf2-sha256$600000$!!$" + parts[3],
		"pbkdf2-sha256$600000$" + parts[2] + "$",
		"pbkdf2-sha256$600000$" + parts[2] + "$" + parts[3] + "$x",
	} {
		if CheckPassword(enc, "correct horse battery") {
			t.Errorf("%q accepted", enc)
		}
	}
}

func TestValidPassword(t *testing.T) {
	for _, tc := range []struct {
		pw, email string
		ok        bool
	}{
		{"elevenchars", "a@b.example", false},
		{"twelve chars", "a@b.example", true},
		{strings.Repeat("x", 128), "a@b.example", true},
		{strings.Repeat("x", 129), "a@b.example", false},
		{"Ana@Acme.Example", "ana@acme.example", false},
		{strings.Repeat("🔑", 12), "a@b.example", true},
		{strings.Repeat("🔑", 11), "a@b.example", false},
	} {
		if err := ValidPassword(tc.pw, tc.email); (err == nil) != tc.ok {
			t.Errorf("ValidPassword(%q) = %v, want ok=%v", tc.pw, err, tc.ok)
		}
	}
}
