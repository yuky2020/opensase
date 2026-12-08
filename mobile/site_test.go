package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
)

// The enrolment hook sets the site of a Branch Connector (ADR-0041).
func TestEnrollRequestHookSetsSite(t *testing.T) {
	fc := newFakeCloud(t)
	e, _ := newTestEngine(t, fc)
	e.SetEnrollRequestHook(func(r *api.EnrollRequest) { r.Site = "milan" })
	if err := e.Enroll(fc.cp.URL, "pk-good", "branch-1"); err != nil {
		t.Fatal(err)
	}
	fc.mu.Lock()
	got := fc.lastEnrollReq
	fc.mu.Unlock()
	if got == nil || got.Site != "milan" {
		t.Fatalf("enroll request site = %+v, want milan", got)
	}
}

func TestClaimSiteActive(t *testing.T) {
	sampleMaps := []api.SiteMapping{{Subnet: "192.168.1.0/24", MappedTo: "10.201.1.0/24"}}
	tests := []struct {
		name       string
		status     int
		active     string
		mappings   []api.SiteMapping
		wantErr    bool
		wantStatus int // HTTPStatus of the error; 0: not an HTTP error
	}{
		{name: "claim accepted", status: http.StatusOK, active: testDevice},
		{name: "claim accepted with mappings", status: http.StatusOK, active: testDevice, mappings: sampleMaps},
		{name: "anti-flap keeps the peer", status: http.StatusOK, active: "dev-2", wantErr: true},
		{name: "not a connector", status: http.StatusForbidden, wantErr: true, wantStatus: http.StatusForbidden},
		{name: "mapping mismatch conflict", status: http.StatusConflict, mappings: sampleMaps, wantErr: true, wantStatus: http.StatusConflict},
		{name: "server error", status: http.StatusInternalServerError, wantErr: true, wantStatus: http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fc := newFakeCloud(t)
			e, _ := enrolled(t, fc)
			var (
				gotSite     string
				gotMappings []api.SiteMapping
			)
			mux := http.NewServeMux()
			mux.HandleFunc("POST /v1/site/active", fc.requireCert(func(w http.ResponseWriter, r *http.Request) {
				var req api.SiteActiveRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, "bad json", http.StatusBadRequest)
					return
				}
				fc.mu.Lock()
				gotSite = req.SiteID
				gotMappings = req.Mappings
				fc.mu.Unlock()
				if tt.status != http.StatusOK {
					http.Error(w, "nope", tt.status)
					return
				}
				_ = json.NewEncoder(w).Encode(api.SiteActiveResponse{SiteID: "site-1", Active: tt.active, Epoch: 3})
			}))
			srv := startTLS(t, fc.pki, mux, true, pki.ControlPlaneURI())
			e.en.Load().resp.ControlURL = srv.URL

			resp, err := e.ClaimSiteActive(context.Background(), " milan ", tt.mappings...)
			fc.mu.Lock()
			sent := gotSite
			sentMaps := gotMappings
			fc.mu.Unlock()
			if sent != "milan" {
				t.Fatalf("siteId sent = %q, want milan", sent)
			}
			if !slices.Equal(sentMaps, tt.mappings) {
				t.Fatalf("mappings sent = %+v, want %+v", sentMaps, tt.mappings)
			}
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			var hs interface{ HTTPStatus() int }
			gotStatus := 0
			if errors.As(err, &hs) {
				gotStatus = hs.HTTPStatus()
			}
			if gotStatus != tt.wantStatus {
				t.Fatalf("HTTPStatus = %d, want %d (err %v)", gotStatus, tt.wantStatus, err)
			}
			if tt.status == http.StatusOK && (resp.Active != tt.active || resp.Epoch != 3) {
				t.Fatalf("resp = %+v", resp)
			}
		})
	}
}

func TestClaimSiteActiveRequiresEnrollmentAndSite(t *testing.T) {
	fc := newFakeCloud(t)
	e, _ := newTestEngine(t, fc)
	if _, err := e.ClaimSiteActive(context.Background(), "milan"); err == nil {
		t.Fatal("claim accepted before enrolment")
	}
	e, _ = enrolled(t, fc)
	if _, err := e.ClaimSiteActive(context.Background(), " "); err == nil {
		t.Fatal("claim accepted without a site")
	}
}
