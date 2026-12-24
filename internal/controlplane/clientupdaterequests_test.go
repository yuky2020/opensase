package controlplane

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
)

func TestCleanUpdateError(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "empty",
			in:   "",
			want: "",
		},
		{
			name: "plain text unchanged",
			in:   "package manager busy",
			want: "package manager busy",
		},
		{
			name: "whitespace collapsed and trimmed",
			in:   "  checksum\t\n mismatch \r\n again  ",
			want: "checksum mismatch again",
		},
		{
			name: "only control chars and spaces",
			in:   "\x00\x07\t\r\n ",
			want: "",
		},
		{
			name: "terminal escape characters replaced",
			in:   "\x1b[31mfailed\x1b[0m\x07",
			want: "[31mfailed [0m",
		},
		{
			name: "C1 CSI control character replaced",
			in:   "err\u009b31mred",
			want: "err 31mred",
		},
		{
			name: "bidi override U+202E and format chars dropped",
			in:   "safe\u202Etxt.exe\u200B",
			want: "safetxt.exe",
		},
		{
			name: "invalid UTF-8 bytes removed",
			in:   "bad\xff\xfeutf8",
			want: "badutf8",
		},
		{
			name: "exact 200 ASCII bytes kept",
			in:   strings.Repeat("a", 200),
			want: strings.Repeat("a", 200),
		},
		{
			name: "201 ASCII bytes cut to 200",
			in:   strings.Repeat("a", 201),
			want: strings.Repeat("a", 200),
		},
		{
			name: "2-byte runes fitting exact 200 bytes",
			in:   strings.Repeat("é", 100),
			want: strings.Repeat("é", 100),
		},
		{
			name: "2-byte runes exceeding 200 bytes",
			in:   strings.Repeat("é", 101),
			want: strings.Repeat("é", 100),
		},
		{
			name: "2-byte rune crossing 200 byte boundary",
			in:   "a" + strings.Repeat("é", 100),
			want: "a" + strings.Repeat("é", 99),
		},
		{
			name: "3-byte rune crossing 200 byte boundary",
			in:   strings.Repeat("€", 67),
			want: strings.Repeat("€", 66),
		},
		{
			name: "4-byte rune crossing 200 byte boundary",
			in:   "ab" + strings.Repeat("🚀", 50),
			want: "ab" + strings.Repeat("🚀", 49),
		},
		{
			name: "trailing space after cut trimmed",
			in:   strings.Repeat("a", 199) + " next",
			want: strings.Repeat("a", 199),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := cleanUpdateError(tc.in)
			if got != tc.want {
				t.Fatalf("cleanUpdateError(%q) = %q (%d bytes), want %q (%d bytes)", tc.in, got, len(got), tc.want, len(tc.want))
			}
			if len(got) > clientUpdateMaxErrorBytes {
				t.Fatalf("length %d exceeds %d bytes", len(got), clientUpdateMaxErrorBytes)
			}
			if !utf8.ValidString(got) {
				t.Fatalf("result %q is not valid UTF-8", got)
			}
		})
	}
}

func TestClientUpdateRequestsAdmin(t *testing.T) {
	clk := newMeshClock()
	e := newEnvCfg(t, func(c *Config) {
		c.Version = "1.4.0"
		c.Now = clk.Now
	})
	key := e.setupTenant(10)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, http.StatusCreated)
	e.adminDo("POST", "/v1/admin/tenants/beta/users", api.AdminUser{ID: "u-beta", Email: "b@beta"}, http.StatusCreated)
	e.adminDo("PUT", "/v1/admin/tenants/beta/policy", examplePolicy(), http.StatusNoContent)
	var betaPK api.ProvisioningKey
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/beta/provisioning-keys", api.ProvisioningKeyRequest{UserID: "u-beta", MaxUses: 2}, http.StatusCreated), &betaPK); err != nil {
		t.Fatal(err)
	}
	erBeta, _ := e.enroll(betaPK.Key)

	mint := func(tenant, role string) api.AdminTokenCreated {
		t.Helper()
		var c api.AdminTokenCreated
		raw := e.adminDo("POST", "/v1/admin/tenants/"+tenant+"/admin-tokens", api.AdminTokenRequest{Name: tenant + "-" + role, Role: role}, http.StatusCreated)
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("unmarshal token: %v", err)
		}
		return c
	}

	viewerCred := mint("acme", api.TenantRoleViewer)
	editorCred := mint("acme", api.TenantRolePolicyEditor)
	adminCred := mint("acme", api.TenantRoleAdmin)
	betaAdminCred := mint("beta", api.TenantRoleAdmin)

	as := func(tok, method, path string, body any) (int, []byte) {
		t.Helper()
		resp, b := e.do(e.admin, method, path, body, map[string]string{"Authorization": "Bearer " + tok})
		return resp.StatusCode, b
	}

	snapVersion := func(t *testing.T, dev *http.Client) uint64 {
		t.Helper()
		resp, body := e.do(dev, http.MethodGet, "/v1/snapshot", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/snapshot: %d %s", resp.StatusCode, body)
		}
		var envl policy.Envelope
		if err := json.Unmarshal(body, &envl); err != nil {
			t.Fatal(err)
		}
		snap, err := policy.Verify(&envl, e.keys)
		if err != nil {
			t.Fatal(err)
		}
		return snap.Version
	}

	reportVersion := func(t *testing.T, dev *http.Client, ver string) {
		t.Helper()
		resp, body := e.do(dev, http.MethodPost, "/v1/posture", api.Posture{
			OS:            "linux",
			OSVersion:     "6.1",
			ClientVersion: ver,
		}, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("POST /v1/posture: %d %s", resp.StatusCode, body)
		}
	}

	listDevices := func(t *testing.T, tenant string) map[string]api.ClientUpdateDevice {
		t.Helper()
		raw := e.adminDo(http.MethodGet, "/v1/admin/tenants/"+tenant+"/client-updates/devices", nil, http.StatusOK)
		var list []api.ClientUpdateDevice
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatalf("unmarshal devices %q: %v", raw, err)
		}
		byID := make(map[string]api.ClientUpdateDevice, len(list))
		for _, item := range list {
			byID[item.DeviceID] = item
		}
		return byID
	}

	t.Run("empty device list returns empty JSON array", func(t *testing.T) {
		raw := e.adminDo(http.MethodGet, "/v1/admin/tenants/acme/client-updates/devices", nil, http.StatusOK)
		if strings.TrimSpace(string(raw)) != "[]" {
			t.Fatalf("empty devices body = %s, want []", raw)
		}
	})

	erNoPosture, certNoPosture := e.enroll(key)
	devNoPosture := e.client(&certNoPosture)

	erDevVer, certDevVer := e.enroll(key)
	devDevVer := e.client(&certDevVer)
	reportVersion(t, devDevVer, "dev")

	erOld, certOld := e.enroll(key)
	devOld := e.client(&certOld)
	reportVersion(t, devOld, "1.3.0")

	erCurrent, certCurrent := e.enroll(key)
	devCurrent := e.client(&certCurrent)
	reportVersion(t, devCurrent, "1.4.0")

	erNewer, certNewer := e.enroll(key)
	devNewer := e.client(&certNewer)
	reportVersion(t, devNewer, "v1.5.0")

	erUntouched, certUntouched := e.enroll(key)
	devUntouched := e.client(&certUntouched)
	reportVersion(t, devUntouched, "1.3.0")

	erRevoked, _ := e.enroll(key)
	e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/devices/"+erRevoked.DeviceID+"/revoke", nil, http.StatusNoContent)

	t.Run("validation errors store nothing", func(t *testing.T) {
		manyIDs := make([]string, 501)
		for i := range manyIDs {
			manyIDs[i] = fmt.Sprintf("dev-%d", i)
		}
		cases := []struct {
			desc       string
			req        api.ClientUpdateRequestCreate
			wantSubstr string
			forbidWord string
		}{
			{
				desc: "nil deviceIds",
				req:  api.ClientUpdateRequestCreate{},
			},
			{
				desc: "empty deviceIds",
				req:  api.ClientUpdateRequestCreate{DeviceIDs: []string{}},
			},
			{
				desc: "501 devices",
				req:  api.ClientUpdateRequestCreate{DeviceIDs: manyIDs},
			},
			{
				desc: "invalid version dev",
				req:  api.ClientUpdateRequestCreate{DeviceIDs: []string{erOld.DeviceID}, Version: "dev"},
			},
			{
				desc: "short version",
				req:  api.ClientUpdateRequestCreate{DeviceIDs: []string{erOld.DeviceID}, Version: "1.4"},
			},
			{
				desc: "double v version",
				req:  api.ClientUpdateRequestCreate{DeviceIDs: []string{erOld.DeviceID}, Version: "vv1.4.0"},
			},
			{
				desc: "build metadata version",
				req:  api.ClientUpdateRequestCreate{DeviceIDs: []string{erOld.DeviceID}, Version: "1.4.0+dirty"},
			},
			{
				desc:       "unknown device mixed with valid device",
				req:        api.ClientUpdateRequestCreate{DeviceIDs: []string{erOld.DeviceID, "ghost-device"}},
				wantSubstr: "unknown or revoked device",
			},
			{
				desc:       "revoked device mixed with valid device",
				req:        api.ClientUpdateRequestCreate{DeviceIDs: []string{erOld.DeviceID, erRevoked.DeviceID}},
				wantSubstr: "unknown or revoked device",
			},
			{
				desc:       "other tenant device mixed with valid device",
				req:        api.ClientUpdateRequestCreate{DeviceIDs: []string{erOld.DeviceID, erBeta.DeviceID}},
				wantSubstr: "unknown or revoked device",
				forbidWord: "beta",
			},
		}
		for _, tc := range cases {
			code, b := as(testToken, http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", tc.req)
			if code != http.StatusBadRequest {
				t.Errorf("%s: status %d want 400: %s", tc.desc, code, b)
				continue
			}
			if tc.wantSubstr != "" && !strings.Contains(string(b), tc.wantSubstr) {
				t.Errorf("%s: body %q does not contain %q", tc.desc, b, tc.wantSubstr)
			}
			if tc.forbidWord != "" && strings.Contains(strings.ToLower(string(b)), tc.forbidWord) {
				t.Errorf("%s: body %q leaks %q", tc.desc, b, tc.forbidWord)
			}
		}
		for id, item := range listDevices(t, "acme") {
			if item.Request != nil {
				t.Fatalf("device %s unexpectedly got request after 400s: %+v", id, item.Request)
			}
		}
	})

	t.Run("no version to request on dev build without recommendation", func(t *testing.T) {
		eDev := newEnvCfg(t, func(c *Config) { c.Version = "dev" })
		devKey := eDev.setupTenant(1)
		er, cert := eDev.enroll(devKey)
		dev := eDev.client(&cert)
		resp, body := eDev.do(dev, http.MethodPost, "/v1/posture", api.Posture{
			OS:            "linux",
			OSVersion:     "6.1",
			ClientVersion: "1.4.0",
		}, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("POST /v1/posture: %d %s", resp.StatusCode, body)
		}

		// With no target version, UpToDate must be false even with a valid semver reported.
		raw := eDev.adminDo(http.MethodGet, "/v1/admin/tenants/acme/client-updates/devices", nil, http.StatusOK)
		var list []api.ClientUpdateDevice
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 || list[0].DeviceID != er.DeviceID || list[0].UpToDate {
			t.Fatalf("devices without target = %+v, want UpToDate=false", list)
		}

		errBody := eDev.adminDo(http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", api.ClientUpdateRequestCreate{
			DeviceIDs: []string{er.DeviceID},
		}, http.StatusBadRequest)
		if !strings.Contains(string(errBody), "no version to request") {
			t.Fatalf("body = %q, want 'no version to request'", errBody)
		}
	})

	var reqIDNoPosture string

	t.Run("create deduplicates, skips up-to-date, includes dev and unknown, wakes long-poll", func(t *testing.T) {
		beforeNoPosture := snapVersion(t, devNoPosture)
		beforeDevVer := snapVersion(t, devDevVer)
		beforeOld := snapVersion(t, devOld)
		beforeCurrent := snapVersion(t, devCurrent)
		beforeNewer := snapVersion(t, devNewer)
		beforeUntouched := snapVersion(t, devUntouched)

		type pollRes struct {
			code int
			tag  string
		}
		pollCh := make(chan pollRes, 1)
		go func() {
			req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/v1/snapshot?wait=30", nil)
			req.Header.Set("If-None-Match", etag(beforeOld))
			resp, err := devOld.Do(req)
			if err != nil {
				pollCh <- pollRes{}
				return
			}
			_ = resp.Body.Close()
			pollCh <- pollRes{code: resp.StatusCode, tag: resp.Header.Get("ETag")}
		}()
		waitUntil(t, func() bool {
			e.s.polls.mu.Lock()
			n := e.s.polls.n[erOld.DeviceID]
			e.s.polls.mu.Unlock()
			return n == 1
		})

		code, raw := as(adminCred.Token, http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", api.ClientUpdateRequestCreate{
			DeviceIDs: []string{
				erCurrent.DeviceID,
				erOld.DeviceID,
				erDevVer.DeviceID,
				erOld.DeviceID,
				erNewer.DeviceID,
				erNoPosture.DeviceID,
				erDevVer.DeviceID,
			},
		})
		if code != http.StatusOK {
			t.Fatalf("POST requests: %d %s", code, raw)
		}
		var res api.ClientUpdateRequestResult
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if res.Version != "1.4.0" {
			t.Fatalf("version = %q, want 1.4.0", res.Version)
		}
		wantReq := []string{erOld.DeviceID, erDevVer.DeviceID, erNoPosture.DeviceID}
		wantUp := []string{erCurrent.DeviceID, erNewer.DeviceID}
		if !slices.Equal(res.Requested, wantReq) {
			t.Fatalf("requested = %v, want %v", res.Requested, wantReq)
		}
		if !slices.Equal(res.UpToDate, wantUp) {
			t.Fatalf("upToDate = %v, want %v", res.UpToDate, wantUp)
		}

		afterNoPosture := snapVersion(t, devNoPosture)
		afterDevVer := snapVersion(t, devDevVer)
		afterOld := snapVersion(t, devOld)
		afterCurrent := snapVersion(t, devCurrent)
		afterNewer := snapVersion(t, devNewer)
		afterUntouched := snapVersion(t, devUntouched)

		if afterNoPosture <= beforeNoPosture || afterDevVer <= beforeDevVer || afterOld <= beforeOld {
			t.Fatalf("requested device snapshot versions did not increase: noPosture %d->%d, dev %d->%d, old %d->%d",
				beforeNoPosture, afterNoPosture, beforeDevVer, afterDevVer, beforeOld, afterOld)
		}
		if afterCurrent != beforeCurrent || afterNewer != beforeNewer || afterUntouched != beforeUntouched {
			t.Fatalf("non-requested device snapshot version changed: current %d->%d, newer %d->%d, untouched %d->%d",
				beforeCurrent, afterCurrent, beforeNewer, afterNewer, beforeUntouched, afterUntouched)
		}

		select {
		case pr := <-pollCh:
			if pr.code != http.StatusOK || pr.tag != etag(afterOld) {
				t.Fatalf("long-poll woke with %+v, want 200 and %s", pr, etag(afterOld))
			}
		case <-time.After(10 * time.Second):
			t.Fatal("long-poll did not wake after creating update request")
		}

		devs := listDevices(t, "acme")
		if len(devs) != 6 {
			t.Fatalf("listed %d devices, want 6 (revoked excluded): %+v", len(devs), devs)
		}
		if _, ok := devs[erRevoked.DeviceID]; ok {
			t.Fatal("revoked device must not be listed")
		}
		wantActor := "token:" + adminCred.ID
		wantExp := clk.Now().Add(clientUpdateRequestTTL)
		for _, id := range wantReq {
			d := devs[id]
			if d.UpToDate || d.Request == nil {
				t.Fatalf("device %s: got %+v, want open request and UpToDate=false", id, d)
			}
			if d.Request.Version != "1.4.0" || d.Request.RequestedBy != wantActor ||
				!d.Request.CreatedAt.Equal(clk.Now()) || !d.Request.ExpiresAt.Equal(wantExp) {
				t.Fatalf("device %s request = %+v", id, d.Request)
			}
		}
		reqIDNoPosture = devs[erNoPosture.DeviceID].Request.ID
		for _, id := range wantUp {
			d := devs[id]
			if !d.UpToDate || d.Request != nil {
				t.Fatalf("up-to-date device %s: got %+v, want UpToDate=true and Request=nil", id, d)
			}
		}
		if u := devs[erUntouched.DeviceID]; u.UpToDate || u.Request != nil || u.ClientVersion != "1.3.0" {
			t.Fatalf("untouched device = %+v", u)
		}
	})

	t.Run("non-null slices when all devices are up-to-date or all requested", func(t *testing.T) {
		rawAllUp := e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", api.ClientUpdateRequestCreate{
			DeviceIDs: []string{erCurrent.DeviceID},
			Version:   "v1.4.0",
		}, http.StatusOK)
		if !strings.Contains(string(rawAllUp), `"requested":[]`) {
			t.Fatalf("expected non-null empty requested slice, got %s", rawAllUp)
		}
		rawAllReq := e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", api.ClientUpdateRequestCreate{
			DeviceIDs: []string{erUntouched.DeviceID},
			Version:   "v1.5.0",
		}, http.StatusOK)
		if !strings.Contains(string(rawAllReq), `"upToDate":[]`) {
			t.Fatalf("expected non-null empty upToDate slice, got %s", rawAllReq)
		}
		// Clean up the temporary request on erUntouched.
		untouchedReqID := listDevices(t, "acme")[erUntouched.DeviceID].Request.ID
		e.adminDo(http.MethodDelete, "/v1/admin/tenants/acme/client-updates/requests/"+untouchedReqID, nil, http.StatusNoContent)
	})

	t.Run("roles, tenant scoping and admin audit", func(t *testing.T) {
		reqBody := api.ClientUpdateRequestCreate{DeviceIDs: []string{erOld.DeviceID}, Version: "1.5.0"}
		roleCases := []struct {
			desc   string
			tok    string
			method string
			path   string
			body   any
			want   int
		}{
			{"viewer GET devices", viewerCred.Token, http.MethodGet, "/v1/admin/tenants/acme/client-updates/devices", nil, http.StatusOK},
			{"viewer POST requests", viewerCred.Token, http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", reqBody, http.StatusForbidden},
			{"viewer DELETE request", viewerCred.Token, http.MethodDelete, "/v1/admin/tenants/acme/client-updates/requests/" + reqIDNoPosture, nil, http.StatusForbidden},
			{"policy-editor GET devices", editorCred.Token, http.MethodGet, "/v1/admin/tenants/acme/client-updates/devices", nil, http.StatusOK},
			{"policy-editor POST requests", editorCred.Token, http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", reqBody, http.StatusForbidden},
			{"policy-editor DELETE request", editorCred.Token, http.MethodDelete, "/v1/admin/tenants/acme/client-updates/requests/" + reqIDNoPosture, nil, http.StatusForbidden},
			{"other tenant admin GET devices", betaAdminCred.Token, http.MethodGet, "/v1/admin/tenants/acme/client-updates/devices", nil, http.StatusNotFound},
			{"other tenant admin POST requests", betaAdminCred.Token, http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", reqBody, http.StatusNotFound},
			{"other tenant admin DELETE request", betaAdminCred.Token, http.MethodDelete, "/v1/admin/tenants/acme/client-updates/requests/" + reqIDNoPosture, nil, http.StatusNotFound},
			{"unknown tenant GET devices", testToken, http.MethodGet, "/v1/admin/tenants/ghost/client-updates/devices", nil, http.StatusNotFound},
			{"unknown tenant POST requests", testToken, http.MethodPost, "/v1/admin/tenants/ghost/client-updates/requests", reqBody, http.StatusNotFound},
			{"unknown tenant DELETE request", testToken, http.MethodDelete, "/v1/admin/tenants/ghost/client-updates/requests/" + reqIDNoPosture, nil, http.StatusNotFound},
			{"super admin DELETE in wrong tenant", testToken, http.MethodDelete, "/v1/admin/tenants/beta/client-updates/requests/" + reqIDNoPosture, nil, http.StatusNotFound},
			{"tenant admin GET devices", adminCred.Token, http.MethodGet, "/v1/admin/tenants/acme/client-updates/devices", nil, http.StatusOK},
			{"tenant admin DELETE request", adminCred.Token, http.MethodDelete, "/v1/admin/tenants/acme/client-updates/requests/" + reqIDNoPosture, nil, http.StatusNoContent},
			{"tenant admin DELETE already cancelled", adminCred.Token, http.MethodDelete, "/v1/admin/tenants/acme/client-updates/requests/" + reqIDNoPosture, nil, http.StatusNotFound},
		}
		for _, rc := range roleCases {
			code, b := as(rc.tok, rc.method, rc.path, rc.body)
			if code != rc.want {
				t.Errorf("%s: got %d want %d: %s", rc.desc, code, rc.want, b)
			}
		}

		var audit []api.AuditEntry
		if err := json.Unmarshal(e.adminDo(http.MethodGet, "/v1/admin/tenants/acme/audit?limit=100", nil, http.StatusOK), &audit); err != nil {
			t.Fatal(err)
		}
		wantActor := "token:" + adminCred.ID
		var sawCreate, sawCancel bool
		for _, entry := range audit {
			if entry.TenantID != "acme" || entry.Actor != wantActor {
				continue
			}
			if entry.Method == http.MethodPost && entry.Path == "/v1/admin/tenants/acme/client-updates/requests" && entry.Status == http.StatusOK {
				sawCreate = true
			}
			if entry.Method == http.MethodDelete && entry.Path == "/v1/admin/tenants/acme/client-updates/requests/"+reqIDNoPosture && entry.Status == http.StatusNoContent {
				sawCancel = true
			}
		}
		if !sawCreate || !sawCancel {
			t.Fatalf("audit missing entries: create=%v cancel=%v", sawCreate, sawCancel)
		}
	})

	t.Run("device revoked after request is not listed", func(t *testing.T) {
		if devs := listDevices(t, "acme"); devs[erDevVer.DeviceID].Request == nil {
			t.Fatal("expected open request on devDevVer before revocation")
		}
		e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/devices/"+erDevVer.DeviceID+"/revoke", nil, http.StatusNoContent)
		if _, ok := listDevices(t, "acme")[erDevVer.DeviceID]; ok {
			t.Fatal("device revoked after request must not be listed")
		}
	})

	t.Run("concurrent requests from two admins leave one request per device", func(t *testing.T) {
		versions := []string{"1.5.0", "1.6.0"}
		errs := make(chan error, len(versions))
		var wg sync.WaitGroup
		for _, v := range versions {
			wg.Add(1)
			go func(ver string) {
				defer wg.Done()
				code, b := as(adminCred.Token, http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", api.ClientUpdateRequestCreate{
					DeviceIDs: []string{erOld.DeviceID, erUntouched.DeviceID},
					Version:   ver,
				})
				if code != http.StatusOK {
					errs <- fmt.Errorf("POST version %s: status %d: %s", ver, code, b)
				}
			}(v)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		devs := listDevices(t, "acme")
		for _, id := range []string{erOld.DeviceID, erUntouched.DeviceID} {
			r := devs[id].Request
			if r == nil || (r.Version != "1.5.0" && r.Version != "1.6.0") {
				t.Fatalf("device %s request after concurrent POSTs = %+v", id, r)
			}
		}
	})
}

func TestClientUpdateEdgesLifecycle(t *testing.T) {
	clk := newMeshClock()
	e := newEnvCfg(t, func(c *Config) {
		c.Version = "1.3.0"
		c.ClientReleaseURL = "https://mirror.internal/opensase/{version}"
		c.Now = clk.Now
	})
	key := e.setupTenant(4)
	e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/client-updates", api.TenantClientUpdates{
		RecommendedVersion: "",
		AutoUpdate:         "02:00-04:00",
	}, http.StatusOK)

	er1, cert1 := e.enroll(key)
	dev1 := e.client(&cert1)
	er2, cert2 := e.enroll(key)
	dev2 := e.client(&cert2)

	reportVersion := func(t *testing.T, dev *http.Client, ver string) {
		t.Helper()
		resp, body := e.do(dev, http.MethodPost, "/v1/posture", api.Posture{
			OS:            "linux",
			OSVersion:     "6.1",
			ClientVersion: ver,
		}, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("POST /v1/posture: %d %s", resp.StatusCode, body)
		}
	}

	getEdges := func(t *testing.T, dev *http.Client) (api.DeviceEdges, []byte) {
		t.Helper()
		resp, body := e.do(dev, http.MethodGet, "/v1/edges", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/edges: %d %s", resp.StatusCode, body)
		}
		var de api.DeviceEdges
		if err := json.Unmarshal(body, &de); err != nil {
			t.Fatal(err)
		}
		return de, body
	}

	snapVersion := func(t *testing.T, dev *http.Client) uint64 {
		t.Helper()
		resp, body := e.do(dev, http.MethodGet, "/v1/snapshot", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/snapshot: %d %s", resp.StatusCode, body)
		}
		var envl policy.Envelope
		if err := json.Unmarshal(body, &envl); err != nil {
			t.Fatal(err)
		}
		snap, err := policy.Verify(&envl, e.keys)
		if err != nil {
			t.Fatal(err)
		}
		return snap.Version
	}

	getDevice := func(t *testing.T, devID string) api.ClientUpdateDevice {
		t.Helper()
		raw := e.adminDo(http.MethodGet, "/v1/admin/tenants/acme/client-updates/devices", nil, http.StatusOK)
		var list []api.ClientUpdateDevice
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatal(err)
		}
		for _, item := range list {
			if item.DeviceID == devID {
				return item
			}
		}
		t.Fatalf("device %s not found in %+v", devID, list)
		return api.ClientUpdateDevice{}
	}

	reportVersion(t, dev1, "1.2.0")

	t.Run("without a request", func(t *testing.T) {
		de, raw := getEdges(t, dev1)
		want := api.ClientUpdate{
			Version:    "1.3.0",
			ReleaseURL: "https://mirror.internal/opensase/1.3.0/",
			AutoUpdate: "02:00-04:00",
		}
		if de.Update == nil || *de.Update != want {
			t.Fatalf("Update = %+v, want %+v", de.Update, want)
		}
		if strings.Contains(string(raw), `"request"`) {
			t.Fatalf("request field must be omitted when no request is open: %s", raw)
		}
	})

	t.Run("with a request and after expiry and housekeeping", func(t *testing.T) {
		createdAt := clk.Now()
		e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", api.ClientUpdateRequestCreate{
			DeviceIDs: []string{er1.DeviceID},
			Version:   "1.4.0",
		}, http.StatusOK)
		reqID := getDevice(t, er1.DeviceID).Request.ID

		// Requested device gets request version, URL and Request object.
		de1, _ := getEdges(t, dev1)
		if de1.Update == nil || de1.Update.Version != "1.4.0" ||
			de1.Update.ReleaseURL != "https://mirror.internal/opensase/1.4.0/" ||
			de1.Update.AutoUpdate != "02:00-04:00" ||
			de1.Update.Request == nil ||
			de1.Update.Request.ID != reqID ||
			de1.Update.Request.PostponeHours != clientUpdatePostponeHours {
			t.Fatalf("dev1 Update = %+v", de1.Update)
		}

		// Other device is unaffected.
		de2, _ := getEdges(t, dev2)
		if de2.Update == nil || de2.Update.Version != "1.3.0" || de2.Update.Request != nil {
			t.Fatalf("dev2 Update = %+v, want 1.3.0 without request", de2.Update)
		}
		_ = er2

		// Still open one second before expiry.
		clk.Advance(clientUpdateRequestTTL - time.Second)
		de1, _ = getEdges(t, dev1)
		if de1.Update == nil || de1.Update.Request == nil || de1.Update.Request.ID != reqID {
			t.Fatalf("request expired early: %+v", de1.Update)
		}

		// Expired at exact expiry timestamp.
		clk.Advance(time.Second)
		de1, _ = getEdges(t, dev1)
		if de1.Update == nil || de1.Update.Version != "1.3.0" || de1.Update.Request != nil {
			t.Fatalf("expired request still served on /v1/edges: %+v", de1.Update)
		}
		if d := getDevice(t, er1.DeviceID); d.Request != nil {
			t.Fatalf("expired request still listed: %+v", d.Request)
		}

		// Housekeeping removes the expired row from the store.
		if _, err := e.s.cfg.Store.ClientUpdateRequest(t.Context(), er1.DeviceID, createdAt); err != nil {
			t.Fatalf("expected expired row to still exist before housekeeping: %v", err)
		}
		e.s.singletonJobs(t.Context())
		if _, err := e.s.cfg.Store.ClientUpdateRequest(t.Context(), er1.DeviceID, createdAt); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected housekeeping to delete expired request, got err=%v", err)
		}
	})

	t.Run("after cancel wakes long-poll and removes request", func(t *testing.T) {
		e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", api.ClientUpdateRequestCreate{
			DeviceIDs: []string{er1.DeviceID},
			Version:   "1.5.0",
		}, http.StatusOK)
		reqID := getDevice(t, er1.DeviceID).Request.ID

		de1, _ := getEdges(t, dev1)
		if de1.Update == nil || de1.Update.Request == nil || de1.Update.Request.ID != reqID {
			t.Fatalf("expected open request on /v1/edges: %+v", de1.Update)
		}

		verBefore := snapVersion(t, dev1)
		pollDone := make(chan int, 1)
		go func() {
			req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/v1/snapshot?wait=30", nil)
			req.Header.Set("If-None-Match", etag(verBefore))
			resp, err := dev1.Do(req)
			if err != nil {
				pollDone <- 0
				return
			}
			_ = resp.Body.Close()
			pollDone <- resp.StatusCode
		}()
		waitUntil(t, func() bool {
			e.s.polls.mu.Lock()
			n := e.s.polls.n[er1.DeviceID]
			e.s.polls.mu.Unlock()
			return n == 1
		})

		e.adminDo(http.MethodDelete, "/v1/admin/tenants/acme/client-updates/requests/"+reqID, nil, http.StatusNoContent)

		select {
		case code := <-pollDone:
			if code != http.StatusOK {
				t.Fatalf("long-poll after cancel: status %d want 200", code)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("long-poll did not wake on cancel")
		}
		if verAfter := snapVersion(t, dev1); verAfter <= verBefore {
			t.Fatalf("snapshot version did not increase on cancel: %d -> %d", verBefore, verAfter)
		}

		de1, _ = getEdges(t, dev1)
		if de1.Update == nil || de1.Update.Version != "1.3.0" || de1.Update.Request != nil {
			t.Fatalf("cancelled request still on /v1/edges: %+v", de1.Update)
		}
	})

	t.Run("posture report closes request only on equal or newer semver", func(t *testing.T) {
		e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", api.ClientUpdateRequestCreate{
			DeviceIDs: []string{er1.DeviceID},
			Version:   "1.6.0",
		}, http.StatusOK)

		// "dev" does not close the request.
		reportVersion(t, dev1, "dev")
		de1, _ := getEdges(t, dev1)
		if de1.Update == nil || de1.Update.Request == nil || de1.Update.Version != "1.6.0" {
			t.Fatalf("dev posture unexpectedly closed request: %+v", de1.Update)
		}

		// Older version does not close the request.
		reportVersion(t, dev1, "1.5.9")
		de1, _ = getEdges(t, dev1)
		if de1.Update == nil || de1.Update.Request == nil || de1.Update.Version != "1.6.0" {
			t.Fatalf("older posture unexpectedly closed request: %+v", de1.Update)
		}

		// Equal version closes the request.
		reportVersion(t, dev1, "1.6.0")
		de1, _ = getEdges(t, dev1)
		if de1.Update == nil || de1.Update.Version != "1.3.0" || de1.Update.Request != nil {
			t.Fatalf("equal posture did not close request: %+v", de1.Update)
		}
		if d := getDevice(t, er1.DeviceID); d.Request != nil || !d.UpToDate || d.ClientVersion != "1.6.0" {
			t.Fatalf("device after closing posture = %+v", d)
		}

		// Newer version (with leading v) also closes the request.
		e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", api.ClientUpdateRequestCreate{
			DeviceIDs: []string{er1.DeviceID},
			Version:   "1.7.0",
		}, http.StatusOK)
		reportVersion(t, dev1, "v1.8.0")
		de1, _ = getEdges(t, dev1)
		if de1.Update == nil || de1.Update.Request != nil {
			t.Fatalf("newer posture did not close request: %+v", de1.Update)
		}
	})

	t.Run("dev control plane still delivers explicit request on /v1/edges", func(t *testing.T) {
		eDev := newEnvCfg(t, func(c *Config) { c.Version = "dev" })
		devKey := eDev.setupTenant(1)
		er, cert := eDev.enroll(devKey)
		dev := eDev.client(&cert)

		// Without request: no update field.
		resp, body := eDev.do(dev, http.MethodGet, "/v1/edges", nil, nil)
		if resp.StatusCode != http.StatusOK || strings.Contains(string(body), `"update"`) {
			t.Fatalf("GET /v1/edges on dev without request: %d %s", resp.StatusCode, body)
		}

		// With explicit request: update field carries the request.
		eDev.adminDo(http.MethodPost, "/v1/admin/tenants/acme/client-updates/requests", api.ClientUpdateRequestCreate{
			DeviceIDs: []string{er.DeviceID},
			Version:   "1.4.0",
		}, http.StatusOK)
		resp, body = eDev.do(dev, http.MethodGet, "/v1/edges", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/edges with request: %d %s", resp.StatusCode, body)
		}
		var de api.DeviceEdges
		if err := json.Unmarshal(body, &de); err != nil {
			t.Fatal(err)
		}
		if de.Update == nil || de.Update.Version != "1.4.0" || de.Update.Request == nil || de.Update.Request.PostponeHours != clientUpdatePostponeHours {
			t.Fatalf("dev CP Update with explicit request = %+v", de.Update)
		}
	})
}

func TestClientUpdateStatus(t *testing.T) {
	clk := newMeshClock()
	e := newEnvCfg(t, func(c *Config) {
		c.Version = "1.4.0"
		c.Now = clk.Now
	})
	key := e.setupTenant(5)
	er1, cert1 := e.enroll(key)
	dev1 := e.client(&cert1)
	er2, _ := e.enroll(key)
	erRevoked, certRevoked := e.enroll(key)
	devRevoked := e.client(&certRevoked)
	e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/devices/"+erRevoked.DeviceID+"/revoke", nil, http.StatusNoContent)

	// Second tenant to verify isolation of reported status.
	e.adminDo(http.MethodPost, "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, http.StatusCreated)
	e.adminDo(http.MethodPost, "/v1/admin/tenants/beta/users", api.AdminUser{ID: "u-beta", Email: "b@beta"}, http.StatusCreated)
	e.adminDo(http.MethodPut, "/v1/admin/tenants/beta/policy", examplePolicy(), http.StatusNoContent)
	var betaPK api.ProvisioningKey
	if err := json.Unmarshal(e.adminDo(http.MethodPost, "/v1/admin/tenants/beta/provisioning-keys", api.ProvisioningKeyRequest{UserID: "u-beta", MaxUses: 1}, http.StatusCreated), &betaPK); err != nil {
		t.Fatal(err)
	}
	erBeta, _ := e.enroll(betaPK.Key)
	var betaAdmin api.AdminTokenCreated
	if err := json.Unmarshal(e.adminDo(http.MethodPost, "/v1/admin/tenants/beta/admin-tokens", api.AdminTokenRequest{Name: "beta-admin", Role: api.TenantRoleAdmin}, http.StatusCreated), &betaAdmin); err != nil {
		t.Fatal(err)
	}

	t.Run("all valid phases accepted", func(t *testing.T) {
		phases := []string{
			api.UpdatePhaseIdle,
			api.UpdatePhaseWaiting,
			api.UpdatePhaseDownloading,
			api.UpdatePhaseVerifying,
			api.UpdatePhaseInstalling,
			api.UpdatePhaseDone,
			api.UpdatePhaseFailed,
		}
		for _, phase := range phases {
			resp, b := e.do(dev1, http.MethodPost, "/v1/update-status", api.ClientUpdateStatus{
				Phase: phase,
			}, nil)
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("phase %q: status %d want 204: %s", phase, resp.StatusCode, b)
			}
		}
	})

	installBy := clk.Now().Add(24 * time.Hour)
	wantStatus := api.ClientUpdateStatus{
		RequestID:  "req-123-ABC",
		Version:    "1.4.0",
		Phase:      api.UpdatePhaseFailed,
		Error:      "err [31m line2",
		CanInstall: true,
		InstallBy:  installBy,
		ReportedAt: clk.Now(),
	}

	equalStatus := func(a, b api.ClientUpdateStatus) bool {
		return a.RequestID == b.RequestID &&
			a.Version == b.Version &&
			a.Phase == b.Phase &&
			a.Error == b.Error &&
			a.CanInstall == b.CanInstall &&
			a.InstallBy.Equal(b.InstallBy) &&
			a.ReportedAt.Equal(b.ReportedAt)
	}

	t.Run("normalization, error cleaning, server ReportedAt, isolation and user export", func(t *testing.T) {
		resp, b := e.do(dev1, http.MethodPost, "/v1/update-status", api.ClientUpdateStatus{
			RequestID:  "req-123-ABC",
			Version:    "v1.4.0",
			Phase:      api.UpdatePhaseFailed,
			Error:      "err\x1b[31m\u202E\nline2",
			CanInstall: true,
			InstallBy:  installBy,
			ReportedAt: clk.Now().Add(-72 * time.Hour),
		}, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("POST /v1/update-status: %d %s", resp.StatusCode, b)
		}

		// Visible in acme's device list.
		var acmeDevs []api.ClientUpdateDevice
		if err := json.Unmarshal(e.adminDo(http.MethodGet, "/v1/admin/tenants/acme/client-updates/devices", nil, http.StatusOK), &acmeDevs); err != nil {
			t.Fatal(err)
		}
		byID := make(map[string]api.ClientUpdateDevice, len(acmeDevs))
		for _, d := range acmeDevs {
			byID[d.DeviceID] = d
		}
		got := byID[er1.DeviceID].Status
		if got == nil || !equalStatus(*got, wantStatus) {
			t.Fatalf("acme dev1 status = %+v, want %+v", got, wantStatus)
		}
		if byID[er2.DeviceID].Status != nil {
			t.Fatalf("acme dev2 without report has status %+v", byID[er2.DeviceID].Status)
		}

		// Not visible to another tenant.
		var betaDevs []api.ClientUpdateDevice
		if err := json.Unmarshal(e.adminDo(http.MethodGet, "/v1/admin/tenants/beta/client-updates/devices", nil, http.StatusOK), &betaDevs); err != nil {
			t.Fatal(err)
		}
		if len(betaDevs) != 1 || betaDevs[0].DeviceID != erBeta.DeviceID || betaDevs[0].Status != nil {
			t.Fatalf("beta devices = %+v, want only %s with nil status", betaDevs, erBeta.DeviceID)
		}
		resp, _ = e.do(e.admin, http.MethodGet, "/v1/admin/tenants/acme/client-updates/devices", nil, map[string]string{"Authorization": "Bearer " + betaAdmin.Token})
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("beta admin reading acme devices: status %d want 404", resp.StatusCode)
		}

		// Included in user export (ADR-0036, ADR-0065).
		var exported api.UserExport
		if err := json.Unmarshal(e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/users/u1/export", nil, http.StatusOK), &exported); err != nil {
			t.Fatal(err)
		}
		exportedByID := make(map[string]api.ExportedDevice, len(exported.Devices))
		for _, d := range exported.Devices {
			exportedByID[d.ID] = d
		}
		if exportedByID[er1.DeviceID].UpdateStatus == nil || !equalStatus(*exportedByID[er1.DeviceID].UpdateStatus, wantStatus) {
			t.Fatalf("exported dev1 UpdateStatus = %+v, want %+v", exportedByID[er1.DeviceID].UpdateStatus, wantStatus)
		}
		if exportedByID[er2.DeviceID].UpdateStatus != nil {
			t.Fatalf("exported dev2 UpdateStatus = %+v, want nil", exportedByID[er2.DeviceID].UpdateStatus)
		}
	})

	t.Run("validation rejects bad payloads and preserves previous status", func(t *testing.T) {
		badCases := []struct {
			name string
			body any
		}{
			{"empty phase", api.ClientUpdateStatus{Phase: ""}},
			{"unknown phase", api.ClientUpdateStatus{Phase: "rebooting"}},
			{"requestId 65 bytes", api.ClientUpdateStatus{Phase: api.UpdatePhaseWaiting, RequestID: strings.Repeat("a", 65)}},
			{"requestId underscore", api.ClientUpdateStatus{Phase: api.UpdatePhaseWaiting, RequestID: "req_1"}},
			{"requestId space", api.ClientUpdateStatus{Phase: api.UpdatePhaseWaiting, RequestID: "req 1"}},
			{"requestId slash", api.ClientUpdateStatus{Phase: api.UpdatePhaseWaiting, RequestID: "req/1"}},
			{"requestId dot", api.ClientUpdateStatus{Phase: api.UpdatePhaseWaiting, RequestID: "req.1"}},
			{"requestId non-ASCII", api.ClientUpdateStatus{Phase: api.UpdatePhaseWaiting, RequestID: "reqé"}},
			{"version dev", api.ClientUpdateStatus{Phase: api.UpdatePhaseDownloading, Version: "dev"}},
			{"version short", api.ClientUpdateStatus{Phase: api.UpdatePhaseDownloading, Version: "1.4"}},
			{"version double v", api.ClientUpdateStatus{Phase: api.UpdatePhaseDownloading, Version: "vv1.4.0"}},
			{"version build metadata", api.ClientUpdateStatus{Phase: api.UpdatePhaseDownloading, Version: "1.4.0+meta"}},
			{"body over 4 KiB", api.ClientUpdateStatus{Phase: api.UpdatePhaseFailed, Error: strings.Repeat("x", 5000)}},
			{"unknown JSON field", json.RawMessage(`{"phase":"idle","extra":true}`)},
			{"null JSON body", json.RawMessage(`null`)},
		}
		for _, tc := range badCases {
			resp, b := e.do(dev1, http.MethodPost, "/v1/update-status", tc.body, nil)
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s: status %d want 400: %s", tc.name, resp.StatusCode, b)
			}
		}

		// Previous status stayed intact.
		got, err := e.s.cfg.Store.ClientUpdateStatus(t.Context(), er1.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		if !equalStatus(got, wantStatus) {
			t.Fatalf("status changed after rejected reports: got %+v want %+v", got, wantStatus)
		}

		// Boundary valid 64-byte requestId with empty version succeeds.
		maxID := strings.Repeat("aB0-", 16)
		resp, b := e.do(dev1, http.MethodPost, "/v1/update-status", api.ClientUpdateStatus{
			RequestID: maxID,
			Phase:     api.UpdatePhaseIdle,
		}, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("64-byte requestId: status %d want 204: %s", resp.StatusCode, b)
		}
	})

	t.Run("certificate roles on device endpoint", func(t *testing.T) {
		body := api.ClientUpdateStatus{Phase: api.UpdatePhaseIdle}

		// No client certificate -> 401.
		if resp, _ := e.do(e.admin, http.MethodPost, "/v1/update-status", body, nil); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("no cert: status %d want 401", resp.StatusCode)
		}

		// Edge certificate -> 403.
		e.adminDo(http.MethodPost, "/v1/admin/edges", AdminEdge{ID: "edge-1"}, http.StatusCreated)
		ec := e.edgeCert()
		edge := e.client(&ec)
		if resp, b := e.do(edge, http.MethodPost, "/v1/update-status", body, nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("edge cert: status %d want 403: %s", resp.StatusCode, b)
		}

		// Connector certificate -> 403.
		created := e.createConnector("acme", "dc1", "")
		_, connCert := e.enrollConnector(created.ProvisioningKey)
		conn := e.client(&connCert)
		if resp, b := e.do(conn, http.MethodPost, "/v1/update-status", body, nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("connector cert: status %d want 403: %s", resp.StatusCode, b)
		}

		// Revoked device certificate -> 403.
		if resp, b := e.do(devRevoked, http.MethodPost, "/v1/update-status", body, nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("revoked device cert: status %d want 403: %s", resp.StatusCode, b)
		}
	})

	t.Run("per-device rate limit", func(t *testing.T) {
		eRate := newEnvCfg(t, func(c *Config) { c.FlowRate = 2 })
		rk := eRate.setupTenant(2)
		_, c1 := eRate.enroll(rk)
		_, c2 := eRate.enroll(rk)
		d1 := eRate.client(&c1)
		d2 := eRate.client(&c2)
		body := api.ClientUpdateStatus{Phase: api.UpdatePhaseIdle}

		for i := range 2 {
			if resp, b := eRate.do(d1, http.MethodPost, "/v1/update-status", body, nil); resp.StatusCode != http.StatusNoContent {
				t.Fatalf("call %d: status %d want 204: %s", i+1, resp.StatusCode, b)
			}
		}
		if resp, b := eRate.do(d1, http.MethodPost, "/v1/update-status", body, nil); resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("3rd call: status %d want 429: %s", resp.StatusCode, b)
		}
		if resp, b := eRate.do(d2, http.MethodPost, "/v1/update-status", body, nil); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("other device rate-limited: status %d want 204: %s", resp.StatusCode, b)
		}
	})
}
