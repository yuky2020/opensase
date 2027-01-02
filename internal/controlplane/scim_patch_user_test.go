package controlplane

import (
	"fmt"
	"testing"
)

// TestSCIMPatchUser checks SCIM user PATCH operations, validation, atomicity, and device revocation.
func TestSCIMPatchUser(t *testing.T) {
	e := newEnv(t)
	e.setupTenant(1)
	sc := newSCIMClient(e)

	cases := []struct {
		name            string
		ops             []map[string]any
		want            int
		wantUserName    string
		wantDisplayName string
		wantExternalID  string
		wantInactive    bool
	}{
		// Valid updates (status 200).
		{name: "replace userName by path", ops: []map[string]any{{"op": "replace", "path": "userName", "value": "renamed-a@acme.example"}}, want: 200, wantUserName: "renamed-a@acme.example"},
		{name: "replace displayName by path", ops: []map[string]any{{"op": "replace", "path": "displayName", "value": "New Name"}}, want: 200, wantDisplayName: "New Name"},
		{name: "replace externalId by path", ops: []map[string]any{{"op": "replace", "path": "externalId", "value": "ext-new"}}, want: 200, wantExternalID: "ext-new"},
		{name: "replace all three without path", ops: []map[string]any{{"op": "replace", "value": map[string]any{"userName": "renamed-b@acme.example", "displayName": "All New", "externalId": "ext-all"}}}, want: 200, wantUserName: "renamed-b@acme.example", wantDisplayName: "All New", wantExternalID: "ext-all"},
		{name: "add displayName by path", ops: []map[string]any{{"op": "add", "path": "displayName", "value": "Added Name"}}, want: 200, wantDisplayName: "Added Name"},
		{name: "capitalized Replace on displayName", ops: []map[string]any{{"op": "Replace", "path": "displayName", "value": "Capital Name"}}, want: 200, wantDisplayName: "Capital Name"},
		{name: "two operations displayName then externalId", ops: []map[string]any{{"op": "replace", "path": "displayName", "value": "Step Name"}, {"op": "replace", "path": "externalId", "value": "ext-step"}}, want: 200, wantDisplayName: "Step Name", wantExternalID: "ext-step"},
		{name: "active false by path", ops: []map[string]any{{"op": "replace", "path": "active", "value": false}}, want: 200, wantInactive: true},
		{name: "active false without path", ops: []map[string]any{{"op": "replace", "value": map[string]any{"active": false}}}, want: 200, wantInactive: true},
		{name: "active string False by path", ops: []map[string]any{{"op": "replace", "path": "active", "value": "False"}}, want: 200, wantInactive: true},
		{name: "active string True by path", ops: []map[string]any{{"op": "replace", "path": "active", "value": "True"}}, want: 200},
		{name: "unsupported attribute by path", ops: []map[string]any{{"op": "replace", "path": "title", "value": "Engineer"}}, want: 200},
		{name: "empty userName by path keeps base", ops: []map[string]any{{"op": "replace", "path": "userName", "value": ""}}, want: 200},
		{name: "blank userName without path keeps base", ops: []map[string]any{{"op": "replace", "value": map[string]any{"userName": "  "}}}, want: 200},

		// Rejected requests (status 400); user must remain unchanged.
		{name: "userName wrong type by path", ops: []map[string]any{{"op": "replace", "path": "userName", "value": 42}}, want: 400},
		{name: "displayName wrong type by path", ops: []map[string]any{{"op": "replace", "path": "displayName", "value": 42}}, want: 400},
		{name: "externalId wrong type by path", ops: []map[string]any{{"op": "replace", "path": "externalId", "value": 42}}, want: 400},
		{name: "displayName object without path", ops: []map[string]any{{"op": "replace", "value": map[string]any{"displayName": map[string]any{"a": "b"}}}}, want: 400},
		{name: "userName by path missing value", ops: []map[string]any{{"op": "replace", "path": "userName"}}, want: 400},
		{name: "active wrong type by path", ops: []map[string]any{{"op": "replace", "path": "active", "value": 42}}, want: 400},
		{name: "no path with string value", ops: []map[string]any{{"op": "replace", "value": "not-an-object"}}, want: 400},
		{name: "remove op on displayName", ops: []map[string]any{{"op": "remove", "path": "displayName"}}, want: 400},
		{name: "valid displayName then bad externalId", ops: []map[string]any{{"op": "replace", "path": "displayName", "value": "Partial"}, {"op": "replace", "path": "externalId", "value": 42}}, want: 400},
		{name: "active false then unsupported move op", ops: []map[string]any{{"op": "replace", "path": "active", "value": false}, {"op": "move", "path": "displayName", "value": "Moved"}}, want: 400},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prev := e.t
			e.t = t
			defer func() { e.t = prev }()

			baseUserName := fmt.Sprintf("user-%d@acme.example", i)
			baseDisplayName := "Base Name"
			baseExternalID := fmt.Sprintf("ext-%d", i)

			uid := sc.do("POST", "/Users", map[string]any{
				"userName":    baseUserName,
				"displayName": baseDisplayName,
				"externalId":  baseExternalID,
			}, 201)["id"].(string)

			sc.do("PATCH", "/Users/"+uid, map[string]any{
				"schemas":    []string{scimPatchSchema},
				"Operations": tc.ops,
			}, tc.want)

			got := sc.do("GET", "/Users/"+uid, nil, 200)

			wantUserName := tc.wantUserName
			if wantUserName == "" {
				wantUserName = baseUserName
			}
			if got["userName"] != wantUserName {
				t.Fatalf("userName = %v, want %q", got["userName"], wantUserName)
			}

			wantDisplayName := tc.wantDisplayName
			if wantDisplayName == "" {
				wantDisplayName = baseDisplayName
			}
			if got["displayName"] != wantDisplayName {
				t.Fatalf("displayName = %v, want %q", got["displayName"], wantDisplayName)
			}

			wantExternalID := tc.wantExternalID
			if wantExternalID == "" {
				wantExternalID = baseExternalID
			}
			if got["externalId"] != wantExternalID {
				t.Fatalf("externalId = %v, want %q", got["externalId"], wantExternalID)
			}

			wantActive := !tc.wantInactive
			if got["active"] != wantActive {
				t.Fatalf("active = %v, want %v", got["active"], wantActive)
			}
		})
	}

	// Patching an unknown user returns 404.
	sc.do("PATCH", "/Users/nope", map[string]any{
		"schemas":    []string{scimPatchSchema},
		"Operations": []map[string]any{{"op": "replace", "path": "displayName", "value": "Nobody"}},
	}, 404)

	// Deactivating a user via string "False" revokes their enrolled device.
	uid := sc.do("POST", "/Users", map[string]any{"userName": "revoke-patch@acme.example"}, 201)["id"].(string)
	devID := enrollUser(e, uid)

	sc.do("PATCH", "/Users/"+uid, map[string]any{
		"schemas":    []string{scimPatchSchema},
		"Operations": []map[string]any{{"op": "replace", "path": "active", "value": "False"}},
	}, 200)

	d, err := e.s.cfg.Store.GetDevice(t.Context(), devID)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Revoked {
		t.Fatal("device not revoked after PATCH active=\"False\"")
	}
}
