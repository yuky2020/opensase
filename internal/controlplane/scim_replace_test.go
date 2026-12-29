package controlplane

import (
	"encoding/json"
	"net/url"
	"slices"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// scimClient sends authenticated SCIM requests for the acme tenant.
type scimClient struct {
	e     *env
	token string
}

// newSCIMClient issues a SCIM bearer token for the acme tenant.
func newSCIMClient(e *env) *scimClient {
	e.t.Helper()
	var tok struct{ Token string }
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/scim-token", nil, 201), &tok); err != nil || tok.Token == "" {
		e.t.Fatalf("scim token: %+v %v", tok, err)
	}
	return &scimClient{e: e, token: tok.Token}
}

// do sends a SCIM request, asserts the status code, and decodes any JSON response body.
func (c *scimClient) do(method, path string, body any, want int) map[string]any {
	c.e.t.Helper()
	hdr := map[string]string{
		"Authorization": "Bearer " + c.token,
		"Content-Type":  "application/scim+json",
	}
	resp, b := c.e.do(c.e.admin, method, "/scim/v2/acme"+path, body, hdr)
	if resp.StatusCode != want {
		c.e.t.Fatalf("%s %s: status %d want %d: %s", method, path, resp.StatusCode, want, b)
	}
	if len(b) == 0 {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		c.e.t.Fatalf("%s %s: decode %s: %v", method, path, b, err)
	}
	return out
}

// hasRule reports whether the device's latest verified snapshot contains ruleID.
func hasRule(e *env, deviceID, ruleID string) bool {
	e.t.Helper()
	rec, err := e.s.cfg.Store.LatestSnapshot(e.t.Context(), deviceID)
	if err != nil {
		e.t.Fatal(err)
	}
	var env policy.Envelope
	if err := json.Unmarshal(rec.Envelope, &env); err != nil {
		e.t.Fatal(err)
	}
	snap, err := policy.Verify(&env, e.keys)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, r := range snap.Firewall.Rules {
		if r.ID == ruleID {
			return true
		}
	}
	return false
}

// enrollUser creates a single-use provisioning key for userID, enrolls a device, and returns its ID.
func enrollUser(e *env, userID string) string {
	e.t.Helper()
	var k api.ProvisioningKey
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/provisioning-keys", api.ProvisioningKeyRequest{UserID: userID, MaxUses: 1}, 201), &k); err != nil {
		e.t.Fatal(err)
	}
	er, _ := e.enroll(k.Key)
	return er.DeviceID
}

// memberValues extracts the member value strings from a decoded SCIM group.
func memberValues(g map[string]any) []string {
	raw, _ := g["members"].([]any)
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		m, _ := item.(map[string]any)
		v, _ := m["value"].(string)
		out = append(out, v)
	}
	return out
}

// TestSCIMReplaceUser checks user replacement, deactivation, and userName conflicts.
func TestSCIMReplaceUser(t *testing.T) {
	e := newEnv(t)
	e.setupTenant(1)
	sc := newSCIMClient(e)

	t.Run("attributes", func(t *testing.T) {
		prev := e.t
		e.t = t
		defer func() { e.t = prev }()

		u := sc.do("POST", "/Users", map[string]any{
			"schemas":     []string{scimUserSchema},
			"userName":    "attr-old@acme.example",
			"displayName": "Old Name",
			"externalId":  "ext-old",
		}, 201)
		uid := u["id"].(string)

		sc.do("PUT", "/Users/"+uid, map[string]any{
			"schemas":     []string{scimUserSchema},
			"userName":    "attr-new@acme.example",
			"displayName": "New Name",
			"externalId":  "ext-new",
		}, 200)

		got := sc.do("GET", "/Users/"+uid, nil, 200)
		if got["userName"] != "attr-new@acme.example" || got["displayName"] != "New Name" || got["externalId"] != "ext-new" || got["active"] != true {
			t.Fatalf("GET after PUT: %v", got)
		}
	})

	t.Run("active false revokes devices", func(t *testing.T) {
		prev := e.t
		e.t = t
		defer func() { e.t = prev }()

		uid := sc.do("POST", "/Users", map[string]any{"userName": "revoke@acme.example"}, 201)["id"].(string)
		devID := enrollUser(e, uid)

		put := sc.do("PUT", "/Users/"+uid, map[string]any{"userName": "revoke@acme.example", "active": false}, 200)
		if put["active"] != false {
			t.Fatalf("PUT active = %v, want false", put["active"])
		}
		d, err := e.s.cfg.Store.GetDevice(t.Context(), devID)
		if err != nil {
			t.Fatal(err)
		}
		if !d.Revoked {
			t.Fatal("device not revoked after PUT active=false")
		}
	})

	t.Run("no userName keeps the current one", func(t *testing.T) {
		prev := e.t
		e.t = t
		defer func() { e.t = prev }()

		uid := sc.do("POST", "/Users", map[string]any{"userName": "keep@acme.example"}, 201)["id"].(string)
		devID := enrollUser(e, uid)

		sc.do("PUT", "/Users/"+uid, map[string]any{"active": false}, 200)

		got := sc.do("GET", "/Users/"+uid, nil, 200)
		if got["userName"] != "keep@acme.example" || got["active"] != false {
			t.Fatalf("GET after PUT without userName: %v", got)
		}
		d, err := e.s.cfg.Store.GetDevice(t.Context(), devID)
		if err != nil {
			t.Fatal(err)
		}
		if !d.Revoked {
			t.Fatal("device not revoked after PUT without userName")
		}
	})

	t.Run("userName of another user", func(t *testing.T) {
		prev := e.t
		e.t = t
		defer func() { e.t = prev }()

		aName := "dup-a@acme.example"
		bName := "dup-b@acme.example"
		sc.do("POST", "/Users", map[string]any{"userName": aName}, 201)
		bid := sc.do("POST", "/Users", map[string]any{"userName": bName}, 201)["id"].(string)

		sc.do("PUT", "/Users/"+bid, map[string]any{"userName": aName}, 409)
		if got := sc.do("GET", "/Users/"+bid, nil, 200); got["userName"] != bName {
			t.Fatalf("GET after conflicting PUT: userName = %v, want %s", got["userName"], bName)
		}

		sc.do("PATCH", "/Users/"+bid, map[string]any{
			"schemas":    []string{scimPatchSchema},
			"Operations": []map[string]any{{"op": "replace", "value": map[string]any{"userName": aName}}},
		}, 409)
		if got := sc.do("GET", "/Users/"+bid, nil, 200); got["userName"] != bName {
			t.Fatalf("GET after conflicting PATCH: userName = %v, want %s", got["userName"], bName)
		}
	})

	t.Run("unknown user", func(t *testing.T) {
		prev := e.t
		e.t = t
		defer func() { e.t = prev }()

		sc.do("PUT", "/Users/nope", map[string]any{"userName": "nope@acme.example"}, 404)
	})
}

// TestSCIMGroups checks group listing, lookup, replacement, deletion, and snapshot updates.
func TestSCIMGroups(t *testing.T) {
	e := newEnv(t)
	e.setupTenant(1)
	sc := newSCIMClient(e)

	ann := sc.do("POST", "/Users", map[string]any{"userName": "ann@acme.example"}, 201)["id"].(string)
	bob := sc.do("POST", "/Users", map[string]any{"userName": "bob@acme.example"}, 201)["id"].(string)

	p := examplePolicy()
	p.Rules = append(p.Rules, policy.Rule{
		ID:       "sales-only",
		Priority: 50,
		Action:   policy.ActionBlock,
		Groups:   []string{"sales"},
		Match:    policy.Match{CIDRs: []string{"192.0.2.0/24"}},
	})
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", p, 204)

	salesID := sc.do("POST", "/Groups", map[string]any{
		"displayName": "sales",
		"members":     []map[string]string{{"value": ann}},
	}, 201)["id"].(string)
	opsID := sc.do("POST", "/Groups", map[string]any{"displayName": "ops"}, 201)["id"].(string)

	annDev := enrollUser(e, ann)
	bobDev := enrollUser(e, bob)

	if !hasRule(e, annDev, "sales-only") || hasRule(e, bobDev, "sales-only") {
		t.Fatal("sales-only rule not scoped to ann")
	}

	if all := sc.do("GET", "/Groups", nil, 200); all["totalResults"] != float64(2) {
		t.Fatalf("GET /Groups totalResults = %v, want 2", all["totalResults"])
	}
	filtered := sc.do("GET", "/Groups?filter="+url.QueryEscape(`displayName eq "sales"`), nil, 200)
	res, _ := filtered["Resources"].([]any)
	if filtered["totalResults"] != float64(1) || len(res) != 1 {
		t.Fatalf("filtered GET /Groups: %v", filtered)
	}
	if first, _ := res[0].(map[string]any); first["id"] != salesID {
		t.Fatalf("filtered group id = %v, want %s", first["id"], salesID)
	}
	sc.do("GET", "/Groups?filter="+url.QueryEscape(`userName eq "x"`), nil, 400)

	gotSales := sc.do("GET", "/Groups/"+salesID, nil, 200)
	if gotSales["displayName"] != "sales" || !slices.Equal(memberValues(gotSales), []string{ann}) {
		t.Fatalf("GET sales: %v", gotSales)
	}
	sc.do("GET", "/Groups/nope", nil, 404)

	replaced := sc.do("PUT", "/Groups/"+salesID, map[string]any{
		"displayName": "sales",
		"members":     []map[string]string{{"value": bob}},
	}, 200)
	if !slices.Equal(memberValues(replaced), []string{bob}) {
		t.Fatalf("PUT sales members = %v, want [%s]", memberValues(replaced), bob)
	}
	if hasRule(e, annDev, "sales-only") || !hasRule(e, bobDev, "sales-only") {
		t.Fatal("sales-only rule not moved from ann to bob after PUT")
	}

	sc.do("PUT", "/Groups/nope", map[string]any{"displayName": "nope"}, 404)
	sc.do("PUT", "/Groups/"+salesID, map[string]any{"displayName": ""}, 400)
	sc.do("PUT", "/Groups/"+opsID, map[string]any{"displayName": "sales"}, 409)
	if !hasRule(e, bobDev, "sales-only") {
		t.Fatal("bob lost sales-only rule after rejected PUTs")
	}

	sc.do("DELETE", "/Groups/"+salesID, nil, 204)
	sc.do("GET", "/Groups/"+salesID, nil, 404)
	sc.do("DELETE", "/Groups/"+salesID, nil, 404)
	if hasRule(e, bobDev, "sales-only") {
		t.Fatal("bob kept sales-only rule after DELETE")
	}
}
