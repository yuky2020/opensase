package pki

import (
	"crypto/elliptic"
	"crypto/x509"
	"testing"
)

func TestVerifyDevicePeer(t *testing.T) {
	root, err := NewRootCA("provider root")
	if err != nil {
		t.Fatal(err)
	}
	acmeCA, err := root.NewTenantCA("acme")
	if err != nil {
		t.Fatal(err)
	}
	otherCA, err := root.NewTenantCA("other")
	if err != nil {
		t.Fatal(err)
	}
	rogueRoot, err := NewRootCA("rogue root")
	if err != nil {
		t.Fatal(err)
	}
	rogueAcmeCA, err := rogueRoot.NewTenantCA("acme")
	if err != nil {
		t.Fatal(err)
	}

	devAPEM, devALeaf, err := acmeCA.SignDeviceCSR(newCSR(t, elliptic.P256()), "acme", "dev-a", 0)
	if err != nil {
		t.Fatal(err)
	}
	devOtherPEM, _, err := otherCA.SignDeviceCSR(newCSR(t, elliptic.P256()), "other", "dev-a", 0)
	if err != nil {
		t.Fatal(err)
	}
	connPEM, _, err := acmeCA.SignConnectorCSR(newCSR(t, elliptic.P256()), "acme", "conn-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	edgePEM, _, err := root.IssueServerCert(ServerCertOptions{Kind: KindEdge, ID: "edge-1", DNSNames: []string{"edge"}})
	if err != nil {
		t.Fatal(err)
	}
	cpPEM, _, err := root.IssueServerCert(ServerCertOptions{Kind: KindControlPlane, DNSNames: []string{"controlplane"}})
	if err != nil {
		t.Fatal(err)
	}
	rogueDevPEM, rogueDevLeaf, err := rogueAcmeCA.SignDeviceCSR(newCSR(t, elliptic.P256()), "acme", "dev-a", 0)
	if err != nil {
		t.Fatal(err)
	}

	devAChains := verify(t, devAPEM, root)
	devOtherChains := verify(t, devOtherPEM, root)
	connChains := verify(t, connPEM, root)
	edgeChains := verify(t, edgePEM, root)
	cpChains := verify(t, cpPEM, root)
	rogueChains := verify(t, rogueDevPEM, rogueRoot)

	tests := []struct {
		name       string
		chains     [][]*x509.Certificate
		root       *x509.Certificate
		wantTenant string
		wantDevice string
		wantOK     bool
	}{
		{
			name:       "same-tenant device with matching device ID",
			chains:     devAChains,
			root:       root.Cert,
			wantTenant: "acme",
			wantDevice: "dev-a",
			wantOK:     true,
		},
		{
			name:       "same-tenant device with any device ID",
			chains:     devAChains,
			root:       root.Cert,
			wantTenant: "acme",
			wantDevice: "",
			wantOK:     true,
		},
		{
			name:       "same-tenant device anchored at tenant CA",
			chains:     [][]*x509.Certificate{{devALeaf, acmeCA.Cert}},
			root:       root.Cert,
			wantTenant: "acme",
			wantDevice: "dev-a",
			wantOK:     true,
		},
		{
			name:       "other tenant device rejected",
			chains:     devOtherChains,
			root:       root.Cert,
			wantTenant: "acme",
			wantDevice: "",
			wantOK:     false,
		},
		{
			name:       "other tenant device rejected even with matching device ID",
			chains:     devOtherChains,
			root:       root.Cert,
			wantTenant: "acme",
			wantDevice: "dev-a",
			wantOK:     false,
		},
		{
			name:       "wrong device ID rejected",
			chains:     devAChains,
			root:       root.Cert,
			wantTenant: "acme",
			wantDevice: "dev-b",
			wantOK:     false,
		},
		{
			name:       "Edge certificate rejected",
			chains:     edgeChains,
			root:       root.Cert,
			wantTenant: "acme",
			wantDevice: "",
			wantOK:     false,
		},
		{
			name:       "Control Plane certificate rejected",
			chains:     cpChains,
			root:       root.Cert,
			wantTenant: "acme",
			wantDevice: "",
			wantOK:     false,
		},
		{
			name:       "Connector certificate rejected",
			chains:     connChains,
			root:       root.Cert,
			wantTenant: "acme",
			wantDevice: "",
			wantOK:     false,
		},
		{
			name:       "chain ending at rogue root rejected",
			chains:     rogueChains,
			root:       root.Cert,
			wantTenant: "acme",
			wantDevice: "dev-a",
			wantOK:     false,
		},
		{
			name:       "chain anchored at rogue tenant CA rejected",
			chains:     [][]*x509.Certificate{{rogueDevLeaf, rogueAcmeCA.Cert}},
			root:       root.Cert,
			wantTenant: "acme",
			wantDevice: "dev-a",
			wantOK:     false,
		},
		{
			name:       "empty chains rejected",
			chains:     nil,
			root:       root.Cert,
			wantTenant: "acme",
			wantDevice: "",
			wantOK:     false,
		},
		{
			name:       "nil root rejected",
			chains:     devAChains,
			root:       nil,
			wantTenant: "acme",
			wantDevice: "dev-a",
			wantOK:     false,
		},
		{
			name:       "empty wantTenant rejected",
			chains:     devAChains,
			root:       root.Cert,
			wantTenant: "",
			wantDevice: "",
			wantOK:     false,
		},
		{
			name:       "invalid wantDevice rejected",
			chains:     devAChains,
			root:       root.Cert,
			wantTenant: "acme",
			wantDevice: "../evil",
			wantOK:     false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, err := VerifyDevicePeer(tc.chains, tc.root, tc.wantTenant, tc.wantDevice)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("VerifyDevicePeer unexpected error: %v", err)
				}
				if id.Kind != PeerDevice || id.TenantID != "acme" || id.DeviceID != "dev-a" {
					t.Fatalf("identity = %+v, want device acme/dev-a", id)
				}
				return
			}
			if err == nil {
				t.Fatalf("VerifyDevicePeer succeeded with %+v, want error", id)
			}
		})
	}
}
