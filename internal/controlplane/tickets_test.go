package controlplane

import (
	"crypto/tls"
	"net/http"
	"testing"
)

// A session ticket must not stand in for a client certificate's private key.
func TestNoSessionTickets(t *testing.T) {
	e := newEnv(t)
	cache := tls.NewLRUClientSessionCache(4)
	for i := range 2 {
		c := e.client(nil)
		c.Transport.(*http.Transport).TLSClientConfig.ClientSessionCache = cache
		if resp, _ := e.do(c, "GET", "/v1/pki/ca", nil, nil); resp.TLS.DidResume {
			t.Fatalf("connection %d resumed a session", i)
		}
	}
}
