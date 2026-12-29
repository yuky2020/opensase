package main

import (
	"net/url"
	"testing"
)

func TestSSOStartURL(t *testing.T) {
	const returnTo = "http://127.0.0.1:4000/callback"
	tests := []struct {
		name, control, tenant, want string
		wantErr                     bool
	}{
		{name: "plain", control: "https://cp:9443", tenant: "acme", want: "https://cp:9443/v1/enroll/oidc/acme/start"},
		{name: "trailing slash", control: "https://cp:9443/", tenant: "acme", want: "https://cp:9443/v1/enroll/oidc/acme/start"},
		{name: "pin", control: "https://cp:9443#sha256=00ff", tenant: "acme", want: "https://cp:9443/v1/enroll/oidc/acme/start"},
		{name: "base path and pin", control: "https://cp/sase/#sha256=00ff", tenant: "acme", want: "https://cp/sase/v1/enroll/oidc/acme/start"},
		{name: "escaped tenant", control: "https://cp", tenant: "a/b", want: "https://cp/v1/enroll/oidc/a%2Fb/start"},
		{name: "invalid", control: "https://cp:bad port", tenant: "acme", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ssoStartURL(tc.control, tc.tenant, returnTo, "s1")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("got %q, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := tc.want + "?" + url.Values{"return_to": {returnTo}, "state": {"s1"}}.Encode()
			if got != want {
				t.Errorf("got  %s\nwant %s", got, want)
			}
		})
	}
}
