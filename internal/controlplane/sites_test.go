package controlplane

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"slices"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
)

// enrollSite enrolls a Branch Connector into site and returns the status, device ID and an
// mTLS client.
func (e *env) enrollSite(key, site string) (int, string, *http.Client) {
	e.t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	resp, b := e.do(e.admin, "POST", "/v1/enroll", api.EnrollRequest{ProvisioningKey: key, DeviceName: "branch", Platform: "linux", CSRPEM: string(csr), Site: site}, nil)
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, "", nil
	}
	var er api.EnrollResponse
	if err := json.Unmarshal(b, &er); err != nil {
		e.t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	cert, err := tls.X509KeyPair([]byte(er.CertificatePEM), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
	if err != nil {
		e.t.Fatal(err)
	}
	return resp.StatusCode, er.DeviceID, e.client(&cert)
}

func TestSitesAdminEnrollAndFailover(t *testing.T) {
	e := newEnv(t)
	key := e.setupTenant(10)
	e.adminDo("POST", "/v1/admin/edges", api.AdminEdge{ID: "edge-1"}, 201)
	edge := e.client(func() *tls.Certificate { c := e.edgeCert(); return &c }())

	t.Run("validation", func(t *testing.T) {
		cases := []struct {
			name string
			req  api.Site
			want int
		}{
			{"no name", api.Site{Mode: api.SiteModeNAT, Subnets: []string{"10.50.0.0/24"}}, 400},
			{"bad mode", api.Site{Name: "x", Mode: "bridge", Subnets: []string{"10.50.0.0/24"}}, 400},
			{"no subnets", api.Site{Name: "x", Mode: api.SiteModeNAT}, 400},
			{"bad subnet", api.Site{Name: "x", Mode: api.SiteModeNAT, Subnets: []string{"10.50.0.0/33"}}, 400},
			{"public subnet", api.Site{Name: "x", Mode: api.SiteModeRouted, Subnets: []string{"8.8.8.0/24"}}, 400},
			{"three connectors", api.Site{Name: "x", Mode: api.SiteModeNAT, Subnets: []string{"10.50.0.0/24"}, Connectors: []string{"a", "b", "c"}}, 400},
			{"unknown connector", api.Site{Name: "x", Mode: api.SiteModeNAT, Subnets: []string{"10.50.0.0/24"}, Connectors: []string{"ghost"}}, 400},
		}
		for _, c := range cases {
			e.adminDo("POST", "/v1/admin/tenants/acme/sites", c.req, c.want)
		}
	})

	var milan api.Site
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{Name: "milan", Mode: api.SiteModeRouted, Subnets: []string{"10.40.0.0/24"}}, 201), &milan); err != nil {
		t.Fatal(err)
	}
	e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{Name: "milan", Mode: api.SiteModeNAT, Subnets: []string{"10.41.0.0/24"}}, 409)
	e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{Name: "milan-2", Mode: api.SiteModeRouted, Subnets: []string{"10.40.0.0/25"}}, 409)

	// Enrolment joins the site by name; the first connector is active, a third is refused.
	code, gw1, c1 := e.enrollSite(key, "milan")
	if code != 200 {
		t.Fatalf("enroll gw1: %d", code)
	}
	code, gw2, c2 := e.enrollSite(key, milan.ID)
	if code != 200 {
		t.Fatalf("enroll gw2: %d", code)
	}
	if code, _, _ := e.enrollSite(key, "milan"); code != 409 {
		t.Fatalf("third connector: %d", code)
	}
	if code, _, _ := e.enrollSite(key, "rome"); code != 404 {
		t.Fatalf("unknown site: %d", code)
	}

	routesOf := func(dev string) []string {
		t.Helper()
		for _, d := range e.peers(edge).Devices {
			if d.DeviceID == dev {
				return d.Routes
			}
		}
		t.Fatalf("device %s not in peers", dev)
		return nil
	}
	if r := routesOf(gw1); !slices.Equal(r, []string{"10.40.0.0/24"}) {
		t.Fatalf("active routes %v", r)
	}
	if r := routesOf(gw2); len(r) != 0 {
		t.Fatalf("standby routes %v", r)
	}

	// The standby claims the site (VRRP master change); an outsider is refused.
	code, outsiderID, outsider := e.enrollSite(key, "")
	if code != 200 {
		t.Fatalf("enroll outsider: %d", code)
	}
	if resp, _ := e.do(outsider, "POST", "/v1/site/active", api.SiteActiveRequest{SiteID: milan.ID}, nil); resp.StatusCode != 403 {
		t.Fatalf("outsider claim: %d", resp.StatusCode)
	}
	resp, b := e.do(c2, "POST", "/v1/site/active", api.SiteActiveRequest{SiteID: milan.ID}, nil)
	var sa api.SiteActiveResponse
	_ = json.Unmarshal(b, &sa)
	if resp.StatusCode != 200 || sa.Active != gw2 || sa.Epoch != 2 {
		t.Fatalf("claim: %d %+v", resp.StatusCode, sa)
	}
	if r := routesOf(gw2); !slices.Equal(r, []string{"10.40.0.0/24"}) {
		t.Fatalf("routes after failover %v", r)
	}
	if r := routesOf(gw1); len(r) != 0 {
		t.Fatalf("old active still has routes %v", r)
	}
	_ = c1

	// GET shows both connectors with their role; viewers can read, not write.
	var got api.Site
	if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/sites/"+milan.ID, nil, 200), &got); err != nil {
		t.Fatal(err)
	}
	if got.Active != gw2 || len(got.Status) != 2 {
		t.Fatalf("site %+v", got)
	}
	for _, st := range got.Status {
		if st.Active != (st.DeviceID == gw2) || st.Name != "branch" {
			t.Fatalf("status %+v", st)
		}
	}

	// Revoking the active connector clears the routes until the other claims.
	e.adminDo("POST", "/v1/admin/tenants/acme/devices/"+gw2+"/revoke", nil, 204)
	got = api.Site{} // Active is omitted when empty: decode into a fresh value
	if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/sites/"+milan.ID, nil, 200), &got); err != nil {
		t.Fatal(err)
	}
	if got.Active != "" || !slices.Equal(got.Connectors, []string{gw1}) {
		t.Fatalf("after revoke %+v", got)
	}

	// Device routes cannot overlap a routed site; delete keeps the connectors.
	e.adminDo("PUT", "/v1/admin/tenants/acme/devices/"+outsiderID+"/routes", api.DeviceRoutes{CIDRs: []string{"10.40.0.0/26"}}, 409)
	e.adminDo("PUT", "/v1/admin/tenants/acme/devices/"+gw1+"/routes", api.DeviceRoutes{CIDRs: []string{"10.40.0.0/26"}}, 200)
	var list []api.Site
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/sites", nil, 200), &list)
	if len(list) != 1 {
		t.Fatalf("list %+v", list)
	}
	e.adminDo("DELETE", "/v1/admin/tenants/acme/sites/"+milan.ID, nil, 204)
	e.adminDo("DELETE", "/v1/admin/tenants/acme/sites/"+milan.ID, nil, 404)
}
