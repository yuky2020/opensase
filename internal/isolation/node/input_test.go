package node

import (
	"strings"
	"testing"

	"github.com/yuky2020/opensase/internal/isolation"
)

func TestParseInput(t *testing.T) {
	tests := []struct {
		name string
		msg  string
		ok   bool
	}{
		{"click", `{"t":"mouse","e":"down","x":10,"y":20,"b":"left","c":1}`, true},
		{"move", `{"t":"mouse","e":"move","x":0,"y":0}`, true},
		{"wheel", `{"t":"mouse","e":"wheel","x":5,"y":5,"dy":120}`, true},
		{"outside view", `{"t":"mouse","e":"down","x":1280,"y":20,"b":"left"}`, false},
		{"negative", `{"t":"mouse","e":"down","x":-1,"y":20}`, false},
		{"bad button", `{"t":"mouse","e":"down","x":1,"y":1,"b":"back"}`, false},
		{"bad event", `{"t":"mouse","e":"drag","x":1,"y":1}`, false},
		{"huge wheel", `{"t":"mouse","e":"wheel","x":1,"y":1,"dy":1e9}`, false},
		{"many clicks", `{"t":"mouse","e":"down","x":1,"y":1,"c":9}`, false},
		{"key", `{"t":"key","e":"down","key":"a","code":"KeyA","text":"a"}`, true},
		{"key up", `{"t":"key","e":"up","key":"Enter"}`, true},
		{"key no name", `{"t":"key","e":"down"}`, false},
		{"key long text", `{"t":"key","e":"down","key":"a","text":"` + strings.Repeat("x", 20) + `"}`, false},
		{"key long name", `{"t":"key","e":"down","key":"` + strings.Repeat("x", 40) + `"}`, false},
		{"bad modifiers", `{"t":"key","e":"down","key":"a","m":16}`, false},
		{"nav", `{"t":"nav","a":"back"}`, true},
		{"nav bad", `{"t":"nav","a":"history"}`, false},
		{"go", `{"t":"go","url":"https://example.org/"}`, true},
		{"go javascript", `{"t":"go","url":"javascript:alert(1)"}`, false},
		{"go file", `{"t":"go","url":"file:///etc/passwd"}`, false},
		{"size", `{"t":"size","w":1024,"h":700}`, true},
		{"size tiny", `{"t":"size","w":10,"h":10}`, false},
		{"close", `{"t":"close"}`, true},
		{"clipboard", `{"t":"paste","text":"secret"}`, false},
		{"file", `{"t":"file","name":"a.exe"}`, false},
		{"not json", `hello`, false},
		{"too long", `{"t":"go","url":"https://e.com/` + strings.Repeat("a", 2000) + `"}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseInput([]byte(tt.msg), 1280, 720)
			if (err == nil) != tt.ok {
				t.Fatalf("ParseInput(%s) err = %v, want ok %v", tt.msg, err, tt.ok)
			}
		})
	}
}

func TestParseInputClampsSize(t *testing.T) {
	in, err := ParseInput([]byte(`{"t":"size","w":5000,"h":3000}`), 1280, 720)
	if err != nil {
		t.Fatal(err)
	}
	if in.Width != MaxWidth || in.Height != MaxHeight {
		t.Fatalf("size = %dx%d, want %dx%d", in.Width, in.Height, MaxWidth, MaxHeight)
	}
}

func TestKeyUpCarriesNoText(t *testing.T) {
	in, err := ParseInput([]byte(`{"t":"key","e":"up","key":"a","text":"a"}`), 1280, 720)
	if err != nil || in.Text != "" {
		t.Fatalf("key up = %+v, %v", in, err)
	}
}

func FuzzParseInput(f *testing.F) {
	f.Add([]byte(`{"t":"mouse","e":"down","x":10,"y":20,"b":"left","c":1}`))
	f.Add([]byte(`{"t":"go","url":"https://e.com/"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		in, err := ParseInput(b, 1280, 720)
		if err != nil {
			return
		}
		if in.Kind == "go" && isolation.CheckTargetURL(in.URL) != nil {
			t.Fatalf("accepted go to %q", in.URL)
		}
		if in.Kind == "mouse" && (in.X < 0 || in.Y < 0 || in.X >= 1280 || in.Y >= 720) {
			t.Fatalf("accepted mouse at %v,%v", in.X, in.Y)
		}
	})
}

func TestRefuseRequest(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		body     bool
		url      string
		top      bool
		readOnly bool
		want     string
	}{
		{"same site page", "GET", false, "https://example.com/a", true, false, ""},
		{"subdomain page", "GET", false, "https://www.example.com/a", true, false, ""},
		{"other site page", "GET", false, "https://evil.test/", true, false, "site lock"},
		{"suffix trick", "GET", false, "https://notexample.com/", true, false, "site lock"},
		{"other site subresource", "GET", false, "https://cdn.test/x.js", false, false, ""},
		{"top-level file URL", "GET", false, "file:///etc/passwd", true, false, "scheme"},
		{"post allowed", "POST", true, "https://example.com/login", true, false, ""},
		{"post read-only", "POST", true, "https://example.com/login", true, true, "read-only"},
		{"beacon read-only", "POST", true, "https://cdn.test/collect", false, true, "read-only"},
		{"put no body read-only", "PUT", false, "https://example.com/x", false, true, "read-only"},
		{"get with body read-only", "GET", true, "https://example.com/x", false, true, "read-only"},
		{"get read-only", "GET", false, "https://example.com/x", true, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := refuseRequest(tt.method, tt.body, tt.url, tt.top, "example.com", tt.readOnly); got != tt.want {
				t.Fatalf("refuseRequest = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSameSite(t *testing.T) {
	for _, tt := range []struct {
		host, lock string
		want       bool
	}{
		{"example.com", "example.com", true},
		{"a.example.com", "example.com", true},
		{"example.com", "www.example.com", true},
		{"login.example.com", "www.example.com", true},
		{"evilexample.com", "example.com", false},
		{"example.com.evil.test", "example.com", false},
		{"", "example.com", false},
		{"example.com", "", false},
	} {
		if got := sameSite(tt.host, tt.lock); got != tt.want {
			t.Errorf("sameSite(%q, %q) = %v", tt.host, tt.lock, got)
		}
	}
}
