package controlplane

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
)

func TestCheckOIDCAddr(t *testing.T) {
	tests := []struct {
		addr           string
		public, option bool // allowed by default, allowed with the option
	}{
		{"198.51.100.7", true, true},
		{"2001:db8::7", true, true},
		{"10.0.0.5", false, true},
		{"::ffff:10.0.0.5", false, true},
		{"192.168.1.10", false, true},
		{"100.64.0.1", false, true},
		{"fd00:1::5", false, true},
		{"127.0.0.1", false, true},
		{"::1", false, true},
		{"169.254.169.254", false, false},
		{"fe80::1", false, false},
		{"fd00:ec2::254", false, false},
		{"0.0.0.0", false, false},
		{"224.0.0.1", false, false},
	}
	for _, tc := range tests {
		a := netip.MustParseAddr(tc.addr)
		if got := checkOIDCAddr(a, false) == nil; got != tc.public {
			t.Errorf("%s by default: allowed %v, want %v", a, got, tc.public)
		}
		if got := checkOIDCAddr(a, true) == nil; got != tc.option {
			t.Errorf("%s with the option: allowed %v, want %v", a, got, tc.option)
		}
	}
}

func TestCheckOIDCIssuer(t *testing.T) {
	for issuer, want := range map[string]bool{
		"https://idp.example.com":  true,
		"https://198.51.100.7/r":   true,
		"https://10.0.0.5":         false,
		"https://[fd00:1::5]:8443": false,
		"http://localhost:8080":    false,
	} {
		u, err := url.Parse(issuer)
		if err != nil {
			t.Fatal(err)
		}
		if got := checkOIDCIssuer(u, false) == nil; got != want {
			t.Errorf("%s: allowed %v, want %v", issuer, got, want)
		}
		if err := checkOIDCIssuer(u, true); err != nil {
			t.Errorf("%s with the option: %v", issuer, err)
		}
	}
}

// The check runs on the connection, so it also covers names and redirects.
func TestOIDCClientRefusesLocal(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	get := func(c *http.Client) error {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := get(newOIDCClient(false)); !errors.Is(err, errOIDCAddrDisallowed) || hits != 0 {
		t.Fatalf("by default: err %v, %d requests", err, hits)
	}
	if err := get(newOIDCClient(true)); err != nil || hits != 1 {
		t.Fatalf("with the option: err %v, %d requests", err, hits)
	}
}
