package controlplane

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

var errOIDCAddrDisallowed = errors.New("identity provider is not on a public address; the operator allows internal ones with -oidc-allow-private")

// checkOIDCAddr is the address policy for identity providers. A tenant admin chooses the
// issuer, so without allowPrivate the Control Plane connects to public addresses only (SSRF).
// Link-local addresses, which hold the cloud metadata services, are always refused.
func checkOIDCAddr(a netip.Addr, allowPrivate bool) error {
	a = a.Unmap()
	switch {
	case a == awsIMDSv6:
		return errOIDCAddrDisallowed
	case a.IsLoopback() || a.IsPrivate() || isCGNAT(a):
		if allowPrivate {
			return nil
		}
		return errOIDCAddrDisallowed
	case !a.IsGlobalUnicast():
		return errOIDCAddrDisallowed
	}
	return nil
}

// checkOIDCIssuer refuses an issuer that names a refused address directly. Names are checked
// at every connection, after they resolve.
func checkOIDCIssuer(u *url.URL, allowPrivate bool) error {
	if u.Hostname() == "localhost" {
		return checkOIDCAddr(netip.IPv6Loopback(), allowPrivate)
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		return checkOIDCAddr(a, allowPrivate)
	}
	return nil
}

// newOIDCClient returns the client for discovery, keys and tokens of tenants' identity
// providers. The check runs on the address being connected, so a name that changes its answer
// or a redirect does not pass it.
func newOIDCClient(allowPrivate bool) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return errOIDCAddrDisallowed
		}
		return checkOIDCAddr(ap.Addr(), allowPrivate)
	}}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = d.DialContext
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}
