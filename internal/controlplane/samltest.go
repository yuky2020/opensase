package controlplane

import (
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/crewjam/saml"
)

// samlTestRequest names the metadata to try: exactly one of the two.
type samlTestRequest struct {
	IDPMetadataURL string `json:"idpMetadataUrl"`
	IDPMetadataXML string `json:"idpMetadataXml"`
}

// samlTestResult is what the metadata says, for an admin to compare with the provider.
type samlTestResult struct {
	EntityID     string            `json:"entityId"`
	SSOURL       string            `json:"ssoUrl"`
	Certificates []samlCertificate `json:"certificates"`
}

type samlCertificate struct {
	Subject  string    `json:"subject"`
	NotAfter time.Time `json:"notAfter"`
	Expired  bool      `json:"expired"`
}

// handleTestTenantSAML reads and checks identity provider metadata without saving anything.
func (s *Server) handleTestTenantSAML(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.tenantParam(w, r); !ok {
		return
	}
	var req samlTestRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	req.IDPMetadataURL = strings.TrimSpace(req.IDPMetadataURL)
	raw := []byte(strings.TrimSpace(req.IDPMetadataXML))
	if (len(raw) > 0) == (req.IDPMetadataURL != "") {
		writeErr(w, http.StatusBadRequest, "exactly one of idpMetadataXml or idpMetadataUrl is required")
		return
	}
	if req.IDPMetadataURL != "" {
		var err error
		if raw, err = s.fetchSAMLMetadata(r.Context(), req.IDPMetadataURL); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	ed, err := parseAndValidateIDPMetadata(raw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, describeIDP(ed, s.now()))
}

func describeIDP(ed *saml.EntityDescriptor, now time.Time) samlTestResult {
	res := samlTestResult{EntityID: ed.EntityID, Certificates: []samlCertificate{}}
	for _, desc := range ed.IDPSSODescriptors {
		for _, ep := range desc.SingleSignOnServices {
			if res.SSOURL == "" && ep.Binding == saml.HTTPRedirectBinding {
				res.SSOURL = strings.TrimSpace(ep.Location)
			}
		}
		for _, kd := range desc.KeyDescriptors {
			if kd.Use != "" && kd.Use != "signing" {
				continue
			}
			for _, xc := range kd.KeyInfo.X509Data.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(xc.Data), ""))
				if err != nil {
					continue
				}
				c, err := x509.ParseCertificate(der)
				if err != nil {
					continue
				}
				res.Certificates = append(res.Certificates, samlCertificate{
					Subject: c.Subject.String(), NotAfter: c.NotAfter.UTC(), Expired: now.After(c.NotAfter),
				})
			}
		}
	}
	return res
}
