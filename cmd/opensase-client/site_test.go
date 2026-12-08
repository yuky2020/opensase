package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
)

type statusErr int

func (e statusErr) Error() string   { return http.StatusText(int(e)) }
func (e statusErr) HTTPStatus() int { return int(e) }

// fakeClaimer answers the i-th claim with errs[i] (nil: success).
type fakeClaimer struct {
	errs     []error
	calls    int
	sites    []string
	mappings [][]api.SiteMapping
}

func (f *fakeClaimer) ClaimSiteActive(_ context.Context, site string, mappings ...api.SiteMapping) (api.SiteActiveResponse, error) {
	i := f.calls
	f.calls++
	f.sites = append(f.sites, site)
	f.mappings = append(f.mappings, mappings)
	if i < len(f.errs) && f.errs[i] != nil {
		return api.SiteActiveResponse{}, f.errs[i]
	}
	return api.SiteActiveResponse{SiteID: "s1", Active: "dev-1", Epoch: uint64(f.calls)}, nil
}

func TestClaimSite(t *testing.T) {
	netErr := errors.New("dial tcp: connection refused")
	sampleMaps := []api.SiteMapping{{Subnet: "192.168.1.0/24", MappedTo: "10.201.1.0/24"}}
	tests := []struct {
		name      string
		errs      []error
		mappings  []api.SiteMapping
		wantCalls int
		wantErr   bool
	}{
		{name: "first attempt", wantCalls: 1},
		{name: "first attempt with mappings", mappings: sampleMaps, wantCalls: 1},
		{name: "succeeds on the third attempt", errs: []error{netErr, statusErr(http.StatusBadGateway)}, wantCalls: 3},
		{name: "gives up after three attempts", errs: []error{netErr, netErr, netErr, nil}, wantCalls: 3, wantErr: true},
		{name: "forbidden is permanent", errs: []error{statusErr(http.StatusForbidden)}, wantCalls: 1, wantErr: true},
		{name: "conflict is permanent", errs: []error{statusErr(http.StatusConflict)}, mappings: sampleMaps, wantCalls: 1, wantErr: true},
		{name: "429 is retried", errs: []error{statusErr(http.StatusTooManyRequests)}, wantCalls: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeClaimer{errs: tt.errs}
			resp, err := claimSite(context.Background(), f, "milan", tt.mappings, siteClaimAttempts, 0, slog.New(slog.DiscardHandler))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if f.calls != tt.wantCalls {
				t.Fatalf("calls = %d, want %d", f.calls, tt.wantCalls)
			}
			for _, s := range f.sites {
				if s != "milan" {
					t.Fatalf("claimed site %q", s)
				}
			}
			for _, m := range f.mappings {
				if !slices.Equal(m, tt.mappings) {
					t.Fatalf("claimed mappings = %+v, want %+v", m, tt.mappings)
				}
			}
			if !tt.wantErr && resp.Active != "dev-1" {
				t.Fatalf("resp = %+v", resp)
			}
		})
	}
}

func TestClaimSiteStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := &fakeClaimer{errs: []error{errors.New("down"), errors.New("down"), errors.New("down")}}
	if _, err := claimSite(ctx, f, "milan", nil, siteClaimAttempts, siteClaimBackoff, slog.New(slog.DiscardHandler)); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if f.calls != 1 {
		t.Fatalf("calls = %d, want 1", f.calls)
	}
}

func TestSiteClaimRecord(t *testing.T) {
	sampleMaps := []api.SiteMapping{
		{Subnet: "192.168.1.0/24", MappedTo: "10.201.1.0/24"},
		{Subnet: "fd00:1::/64", MappedTo: "fd00:201::/64"},
	}
	tests := []struct {
		name     string
		o        options
		mappings []api.SiteMapping
		flagSite string
		want     siteClaimRecord
		wantErr  string
	}{
		{name: "recorded by -site-claim", o: options{site: " milan ", siteClaim: true}, want: siteClaimRecord{Site: "milan"}},
		{name: "recorded with mappings", o: options{site: "rome", siteClaim: true}, mappings: sampleMaps, want: siteClaimRecord{Site: "rome", Mappings: sampleMaps}},
		{name: "flag wins", o: options{site: "milan", siteClaim: true}, flagSite: "rome", want: siteClaimRecord{Site: "rome"}},
		{name: "flag wins and keeps recorded mappings", o: options{site: "milan", siteClaim: true}, mappings: sampleMaps, flagSite: "rome", want: siteClaimRecord{Site: "rome", Mappings: sampleMaps}},
		{name: "no -site-claim", o: options{site: "milan"}, wantErr: "not enabled"},
		{name: "no -site-claim but flag", o: options{site: "milan"}, flagSite: "rome", want: siteClaimRecord{Site: "rome"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			// A stale record from an earlier run must be removed without -site-claim.
			if err := os.WriteFile(filepath.Join(dir, siteClaimFile), []byte("stale\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := writeSiteClaim(dir, siteClaimValue(tt.o), tt.mappings); err != nil {
				t.Fatal(err)
			}
			got, err := siteClaimRef(dir, tt.flagSite, os.ReadFile)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got.Site != tt.want.Site || !slices.Equal(got.Mappings, tt.want.Mappings) {
				t.Fatalf("got %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
}

func TestSiteClaimLegacyFormat(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, siteClaimFile), []byte("milan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := siteClaimRef(dir, "", os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if got.Site != "milan" || len(got.Mappings) != 0 {
		t.Fatalf("got %+v, want site milan with no mappings", got)
	}
}

func TestSiteClaimFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
	dir := t.TempDir()
	if err := writeSiteClaim(dir, "milan", nil); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, siteClaimFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
	// Removing twice is fine.
	for range 2 {
		if err := writeSiteClaim(dir, "", nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParseGatewayFlagsSite(t *testing.T) {
	if !gatewaySupported() {
		t.Skip("gateway mode is Linux only")
	}
	tests := []struct {
		name    string
		o       options
		wantErr string
	}{
		{name: "site with gateway", o: options{gateway: "10.40.0.0/24", site: "milan"}},
		{name: "site claim", o: options{gateway: "10.40.0.0/24", site: "milan", siteClaim: true}},
		{name: "site without gateway", o: options{site: "milan"}, wantErr: "-site requires -gateway"},
		{name: "claim without site", o: options{gateway: "10.40.0.0/24", siteClaim: true}, wantErr: "-site-claim requires -site"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, _, err := parseGatewayFlags(tt.o)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestRunSiteActiveArgs(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "extra argument", args: []string{"-state", "x", "now"}, wantErr: "unexpected argument"},
		{name: "claim not enabled", args: []string{"-state", "STATE"}, wantErr: "not enabled"},
		{name: "not enrolled", args: []string{"-state", "STATE", "-site", "milan"}, wantErr: "not enrolled"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			args := make([]string, len(tt.args))
			for i, a := range tt.args {
				args[i] = strings.ReplaceAll(a, "STATE", dir)
			}
			var out strings.Builder
			err := runSiteActive(args, &out, log)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if out.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", out.String())
			}
		})
	}
}
