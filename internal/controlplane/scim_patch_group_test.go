package controlplane

import (
	"fmt"
	"slices"
	"testing"
)

// TestSCIMPatchGroup checks SCIM group PATCH operations, validation, and atomicity.
func TestSCIMPatchGroup(t *testing.T) {
	e := newEnv(t)
	e.setupTenant(1)
	sc := newSCIMClient(e)

	ann := sc.do("POST", "/Users", map[string]any{"userName": "ann@acme.example"}, 201)["id"].(string)
	bob := sc.do("POST", "/Users", map[string]any{"userName": "bob@acme.example"}, 201)["id"].(string)
	cat := sc.do("POST", "/Users", map[string]any{"userName": "cat@acme.example"}, 201)["id"].(string)

	ms := func(ids ...string) []map[string]string {
		out := make([]map[string]string, len(ids))
		for i, id := range ids {
			out[i] = map[string]string{"value": id}
		}
		return out
	}
	both := []string{ann, bob}
	annPath := fmt.Sprintf(`members[value eq "%s"]`, ann)

	cases := []struct {
		name        string
		ops         []map[string]any
		want        int
		wantName    string
		wantMembers []string
	}{
		{name: "add by path", ops: []map[string]any{{"op": "add", "path": "members", "value": ms(cat)}}, want: 200, wantMembers: []string{ann, bob, cat}},
		{name: "add existing member", ops: []map[string]any{{"op": "add", "path": "members", "value": ms(ann)}}, want: 200, wantMembers: both},
		{name: "add without path", ops: []map[string]any{{"op": "add", "value": map[string]any{"members": ms(cat)}}}, want: 200, wantMembers: []string{ann, bob, cat}},
		{name: "add capitalized op", ops: []map[string]any{{"op": "Add", "path": "members", "value": ms(cat)}}, want: 200, wantMembers: []string{ann, bob, cat}},
		{name: "remove by path and value", ops: []map[string]any{{"op": "remove", "path": "members", "value": ms(ann)}}, want: 200, wantMembers: []string{bob}},
		{name: "remove by path filter", ops: []map[string]any{{"op": "remove", "path": annPath}}, want: 200, wantMembers: []string{bob}},
		{name: "remove all members", ops: []map[string]any{{"op": "remove", "path": "members"}}, want: 200},
		{name: "replace members", ops: []map[string]any{{"op": "replace", "path": "members", "value": ms(cat)}}, want: 200, wantMembers: []string{cat}},
		{name: "replace members empty", ops: []map[string]any{{"op": "replace", "path": "members", "value": ms()}}, want: 200},
		{name: "replace displayName without path", ops: []map[string]any{{"op": "replace", "value": map[string]any{"displayName": "renamed-a"}}}, want: 200, wantName: "renamed-a", wantMembers: both},
		{name: "replace displayName and members without path", ops: []map[string]any{{"op": "replace", "value": map[string]any{"displayName": "renamed-b", "members": ms(cat)}}}, want: 200, wantName: "renamed-b", wantMembers: []string{cat}},
		{name: "replace displayName by path", ops: []map[string]any{{"op": "replace", "path": "displayName", "value": "renamed-c"}}, want: 200, wantName: "renamed-c", wantMembers: both},
		{name: "add then remove by path filter", ops: []map[string]any{{"op": "add", "path": "members", "value": ms(cat)}, {"op": "remove", "path": annPath}}, want: 200, wantMembers: []string{bob, cat}},
		{name: "unsupported path", ops: []map[string]any{{"op": "replace", "path": "externalId", "value": "ext"}}, want: 400, wantMembers: both},
		{name: "unsupported op", ops: []map[string]any{{"op": "move", "path": "members", "value": ms(cat)}}, want: 400, wantMembers: both},
		{name: "valid add then unsupported op", ops: []map[string]any{{"op": "add", "path": "members", "value": ms(cat)}, {"op": "move", "path": "members", "value": ms(cat)}}, want: 400, wantMembers: both},
		{name: "remove members malformed value", ops: []map[string]any{{"op": "remove", "path": "members", "value": "not-a-list"}}, want: 400, wantMembers: both},
		{name: "remove members single object", ops: []map[string]any{{"op": "remove", "path": "members", "value": map[string]string{"value": ann}}}, want: 400, wantMembers: both},
		{name: "replace members malformed value", ops: []map[string]any{{"op": "replace", "path": "members", "value": "not-a-list"}}, want: 400, wantMembers: both},
		{name: "add members malformed value", ops: []map[string]any{{"op": "add", "path": "members", "value": "not-a-list"}}, want: 400, wantMembers: both},
		{name: "replace without path malformed value", ops: []map[string]any{{"op": "replace", "value": "not-an-object"}}, want: 400, wantMembers: both},
		{name: "replace displayName malformed value", ops: []map[string]any{{"op": "replace", "path": "displayName", "value": 42}}, want: 400, wantMembers: both},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prev := e.t
			e.t = t
			defer func() { e.t = prev }()

			baseName := fmt.Sprintf("group-%d", i)
			gid := sc.do("POST", "/Groups", map[string]any{
				"displayName": baseName,
				"members":     ms(ann, bob),
			}, 201)["id"].(string)

			sc.do("PATCH", "/Groups/"+gid, map[string]any{
				"schemas":    []string{scimPatchSchema},
				"Operations": tc.ops,
			}, tc.want)

			got := sc.do("GET", "/Groups/"+gid, nil, 200)
			wantName := tc.wantName
			if wantName == "" {
				wantName = baseName
			}
			if got["displayName"] != wantName {
				t.Fatalf("displayName = %v, want %q", got["displayName"], wantName)
			}
			gotMembers := memberValues(got)
			wantMembers := slices.Clone(tc.wantMembers)
			slices.Sort(gotMembers)
			slices.Sort(wantMembers)
			if !slices.Equal(gotMembers, wantMembers) {
				t.Fatalf("members = %v, want %v", gotMembers, wantMembers)
			}
		})
	}

	sc.do("PATCH", "/Groups/nope", map[string]any{
		"schemas":    []string{scimPatchSchema},
		"Operations": []map[string]any{{"op": "add", "path": "members", "value": ms(cat)}},
	}, 404)
}
