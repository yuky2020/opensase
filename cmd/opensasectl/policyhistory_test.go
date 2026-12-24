package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

type fakePolicyCall struct {
	method string
	path   string
	match  string
	body   json.RawMessage
}

type fakePolicyDoer struct {
	calls   []fakePolicyCall
	handler func(method, path, match string, in any) (resp any, etag string, err error)
}

func (f *fakePolicyDoer) do(ctx context.Context, method, path string, in, out any) error {
	_, err := f.doIfMatch(ctx, method, path, "", in, out)
	return err
}

func (f *fakePolicyDoer) doIfMatch(_ context.Context, method, path, match string, in, out any) (string, error) {
	var raw json.RawMessage
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return "", err
		}
		raw = b
	}
	f.calls = append(f.calls, fakePolicyCall{method: method, path: path, match: match, body: raw})
	if f.handler == nil {
		return "", nil
	}
	resp, tag, err := f.handler(method, path, match, in)
	if err != nil {
		return tag, err
	}
	if resp != nil && out != nil {
		b, err := json.Marshal(resp)
		if err != nil {
			return tag, err
		}
		return tag, json.Unmarshal(b, out)
	}
	return tag, nil
}

func TestPolicyHistory(t *testing.T) {
	cet := time.FixedZone("CET", 3600)
	t1 := time.Date(2026, 12, 24, 20, 0, 0, 0, cet) // 19:00:00Z in UTC
	t2 := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 12, 24, 17, 0, 0, 0, time.UTC)
	t4 := time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)

	sample := api.PolicyVersions{
		Versions: []api.PolicyVersion{
			{Version: 4, At: t1, Actor: "token:ed-1", Origin: api.PolicyOriginRestore, RestoredFrom: 2, Note: "rollback", Current: true},
			{Version: 3, At: t2, Actor: "super", Origin: api.PolicyOriginSave, Note: "add rule", Erased: true},
			{Version: 2, At: t3, Actor: "token:ad-1", Origin: api.PolicyOriginSave, Erased: true},
			{Version: 1, At: t4, Origin: api.PolicyOriginBaseline},
		},
	}

	tests := []struct {
		name        string
		args        []string
		resp        api.PolicyVersions
		wantPath    string
		wantOut     []string
		wantNoRaw   []string
		wantErr     string
		expectCalls int
	}{
		{
			name:        "default limit table",
			args:        []string{"-tenant", "acme"},
			resp:        sample,
			wantPath:    "/v1/admin/tenants/acme/policy/versions?limit=20",
			expectCalls: 1,
			wantOut: []string{
				"VERSION", "TIME", "AUTHOR", "ORIGIN", "NOTE",
				"4*", "2026-12-24T19:00:00Z", "token:ed-1", "restore (from 2)", "rollback",
				"3", "2026-12-24T18:00:00Z", "super", "save", "add rule (content removed)",
				"2", "2026-12-24T17:00:00Z", "token:ad-1", "content removed",
				"1", "2026-12-24T16:00:00Z", "baseline",
			},
		},
		{
			name:        "custom limit",
			args:        []string{"-tenant", "acme", "-limit", "50"},
			resp:        sample,
			wantPath:    "/v1/admin/tenants/acme/policy/versions?limit=50",
			expectCalls: 1,
			wantOut:     []string{"4*", "rollback"},
		},
		{
			name:        "json output",
			args:        []string{"-tenant", "acme", "-json"},
			resp:        sample,
			wantPath:    "/v1/admin/tenants/acme/policy/versions?limit=20",
			expectCalls: 1,
			wantOut:     []string{`"version": 4`, `"current": true`, `"erased": true`},
		},
		{
			name:        "json empty list",
			args:        []string{"-tenant", "acme", "-json"},
			resp:        api.PolicyVersions{},
			wantPath:    "/v1/admin/tenants/acme/policy/versions?limit=20",
			expectCalls: 1,
			wantOut:     []string{`"versions": []`},
		},
		{
			name: "revert origin shows target version",
			args: []string{"-tenant", "acme"},
			resp: api.PolicyVersions{
				Versions: []api.PolicyVersion{
					{Version: 5, At: t1, Actor: "system", Origin: api.PolicyOriginRevert, RestoredFrom: 2, Current: true},
					{Version: 4, At: t2, Actor: "super", Origin: api.PolicyOriginRevert},
				},
			},
			wantPath:    "/v1/admin/tenants/acme/policy/versions?limit=20",
			expectCalls: 1,
			wantOut:     []string{"5*", "system", "revert (to 2)", "4", "super", "revert"},
		},
		{
			name: "escape sequences in actor origin and note",
			args: []string{"-tenant", "acme"},
			resp: api.PolicyVersions{
				Versions: []api.PolicyVersion{
					{
						Version: 2,
						At:      t2,
						Actor:   "token:\x1b[31mbad",
						Origin:  "save\x1b[2J",
						Note:    "note\x1b[31m\t\n\u009b31m",
						Current: true,
					},
				},
			},
			wantPath:    "/v1/admin/tenants/acme/policy/versions?limit=20",
			expectCalls: 1,
			wantOut:     []string{`"token:\x1b[31mbad"`, `"save\x1b[2J"`, `"note\x1b[31m\t\n\u009b31m"`},
			wantNoRaw:   []string{"\x1b", "\u009b"},
		},
		{
			name:        "limit too low",
			args:        []string{"-tenant", "acme", "-limit", "0"},
			wantErr:     "-limit must be between 1 and 200",
			expectCalls: 0,
		},
		{
			name:        "limit too high",
			args:        []string{"-tenant", "acme", "-limit", "201"},
			wantErr:     "-limit must be between 1 and 200",
			expectCalls: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakePolicyDoer{
				handler: func(_, _, _ string, _ any) (any, string, error) {
					return tt.resp, "", nil
				},
			}
			var stdout, stderr bytes.Buffer
			err := policyHistory(context.Background(), d, tt.args, &stdout, &stderr)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("policyHistory: %v", err)
			}
			if len(d.calls) != tt.expectCalls {
				t.Fatalf("calls = %+v, want %d", d.calls, tt.expectCalls)
			}
			if tt.expectCalls > 0 && (d.calls[0].method != http.MethodGet || d.calls[0].path != tt.wantPath) {
				t.Fatalf("call[0] = %+v, want GET %s", d.calls[0], tt.wantPath)
			}
			got := stdout.String()
			for _, want := range tt.wantOut {
				if !strings.Contains(got, want) {
					t.Errorf("stdout missing %q:\n%s", want, got)
				}
			}
			for _, bad := range tt.wantNoRaw {
				if strings.Contains(got, bad) {
					t.Errorf("stdout contains raw control sequence %q:\n%q", bad, got)
				}
			}
		})
	}
}

func TestPolicyDiffDefaults(t *testing.T) {
	sampleDiff := api.PolicyDiff{
		From: 3,
		To:   5,
		Changes: []api.PolicyDiffEntry{
			{Section: "lockdown", Kind: api.PolicyDiffChanged, New: json.RawMessage("true")},
		},
	}

	tests := []struct {
		name      string
		args      []string
		handler   func(method, path, match string, in any) (any, string, error)
		wantPaths []string
		wantOut   string
		wantErr   string
	}{
		{
			name: "explicit from and to",
			args: []string{"-tenant", "acme", "-from", "2", "-to", "5"},
			handler: func(_, _ string, _ string, _ any) (any, string, error) {
				return sampleDiff, "", nil
			},
			wantPaths: []string{"/v1/admin/tenants/acme/policy/diff?from=2&to=5"},
			wantOut:   "~ lockdown (not set) -> true\n",
		},
		{
			name: "without to uses version in force",
			args: []string{"-tenant", "acme", "-from", "2"},
			handler: func(_, path, _ string, _ any) (any, string, error) {
				if strings.Contains(path, "/versions") {
					return api.PolicyVersions{
						Versions: []api.PolicyVersion{{Version: 5, Current: true}},
					}, "", nil
				}
				return sampleDiff, "", nil
			},
			wantPaths: []string{
				"/v1/admin/tenants/acme/policy/versions?limit=1",
				"/v1/admin/tenants/acme/policy/diff?from=2&to=5",
			},
			wantOut: "~ lockdown (not set) -> true\n",
		},
		{
			name: "without from uses kept version just before to",
			args: []string{"-tenant", "acme", "-to", "5"},
			handler: func(_, path, _ string, _ any) (any, string, error) {
				if strings.Contains(path, "/versions") {
					return api.PolicyVersions{
						Versions: []api.PolicyVersion{{Version: 3}},
					}, "", nil
				}
				return sampleDiff, "", nil
			},
			wantPaths: []string{
				"/v1/admin/tenants/acme/policy/versions?before=5&limit=1",
				"/v1/admin/tenants/acme/policy/diff?from=3&to=5",
			},
			wantOut: "~ lockdown (not set) -> true\n",
		},
		{
			name: "without from or to compares previous kept version to current",
			args: []string{"-tenant", "acme"},
			handler: func(_, path, _ string, _ any) (any, string, error) {
				if strings.Contains(path, "/versions") {
					return api.PolicyVersions{
						Versions: []api.PolicyVersion{
							{Version: 5, Current: true},
							{Version: 3},
						},
					}, "", nil
				}
				return sampleDiff, "", nil
			},
			wantPaths: []string{
				"/v1/admin/tenants/acme/policy/versions?limit=2",
				"/v1/admin/tenants/acme/policy/diff?from=3&to=5",
			},
			wantOut: "~ lockdown (not set) -> true\n",
		},
		{
			name: "oldest version has nothing before it (no flags)",
			args: []string{"-tenant", "acme"},
			handler: func(_, _ string, _ string, _ any) (any, string, error) {
				return api.PolicyVersions{
					Versions: []api.PolicyVersion{{Version: 1, Current: true}},
				}, "", nil
			},
			wantPaths: []string{"/v1/admin/tenants/acme/policy/versions?limit=2"},
			wantErr:   "version 1 has no older kept version",
		},
		{
			name: "oldest version has nothing before it (explicit -to)",
			args: []string{"-tenant", "acme", "-to", "1"},
			handler: func(_, _ string, _ string, _ any) (any, string, error) {
				return api.PolicyVersions{}, "", nil
			},
			wantPaths: []string{"/v1/admin/tenants/acme/policy/versions?before=1&limit=1"},
			wantErr:   "version 1 has no older kept version",
		},
		{
			name:    "zero from rejected",
			args:    []string{"-tenant", "acme", "-from", "0", "-to", "2"},
			wantErr: "-from must be a positive version number",
		},
		{
			name:    "zero to rejected",
			args:    []string{"-tenant", "acme", "-from", "1", "-to", "0"},
			wantErr: "-to must be a positive version number",
		},
		{
			name: "json output",
			args: []string{"-tenant", "acme", "-from", "3", "-to", "5", "-json"},
			handler: func(_, _ string, _ string, _ any) (any, string, error) {
				return sampleDiff, "", nil
			},
			wantPaths: []string{"/v1/admin/tenants/acme/policy/diff?from=3&to=5"},
			wantOut:   `"section": "lockdown"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakePolicyDoer{handler: tt.handler}
			var stdout, stderr bytes.Buffer
			err := policyDiff(context.Background(), d, tt.args, &stdout, &stderr)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("policyDiff: %v", err)
			}
			gotPaths := make([]string, len(d.calls))
			for i, c := range d.calls {
				if c.method != http.MethodGet {
					t.Errorf("call[%d].method = %s, want GET", i, c.method)
				}
				gotPaths[i] = c.path
			}
			if !slices.Equal(gotPaths, tt.wantPaths) {
				t.Fatalf("paths = %v, want %v", gotPaths, tt.wantPaths)
			}
			if tt.wantOut != "" && !strings.Contains(stdout.String(), tt.wantOut) {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.wantOut)
			}
		})
	}
}

func TestPolicyDiffFormatting(t *testing.T) {
	tests := []struct {
		name      string
		diff      api.PolicyDiff
		want      string
		wantNoRaw []string
	}{
		{
			name: "empty",
			diff: api.PolicyDiff{From: 1, To: 2},
			want: "No differences\n",
		},
		{
			name: "added element",
			diff: api.PolicyDiff{
				Changes: []api.PolicyDiffEntry{
					{Section: "rules", ID: "r1", Kind: api.PolicyDiffAdded, New: json.RawMessage(`{"action":"block"}`)},
				},
			},
			want: "+ rules[r1] (not set) -> {\"action\":\"block\"}\n",
		},
		{
			name: "removed element",
			diff: api.PolicyDiff{
				Changes: []api.PolicyDiffEntry{
					{Section: "mesh.rules", ID: "m1", Kind: api.PolicyDiffRemoved, Old: json.RawMessage(`{"id":"m1"}`)},
				},
			},
			want: "- mesh.rules[m1] {\"id\":\"m1\"} -> (not set)\n",
		},
		{
			name: "changed field and unset values",
			diff: api.PolicyDiff{
				Changes: []api.PolicyDiffEntry{
					{Section: "lockdown", Kind: api.PolicyDiffChanged, New: json.RawMessage("true")},
					{Section: "ips.mode", Kind: api.PolicyDiffChanged, Old: json.RawMessage(`"prevent"`)},
					{Section: "rules", ID: "a", Field: "action", Kind: api.PolicyDiffChanged, Old: json.RawMessage(`"allow"`), New: json.RawMessage(`"block"`)},
				},
			},
			want: strings.Join([]string{
				"~ lockdown (not set) -> true",
				`~ ips.mode "prevent" -> (not set)`,
				`~ rules[a] action "allow" -> "block"`,
			}, "\n") + "\n",
		},
		{
			name: "reordered elements and plain list",
			diff: api.PolicyDiff{
				Changes: []api.PolicyDiffEntry{
					{Section: "rules", Kind: api.PolicyDiffReordered, Old: json.RawMessage(`["a","b"]`), New: json.RawMessage(`["b","a"]`)},
					{Section: "categories", Kind: api.PolicyDiffReordered},
				},
			},
			want: "↕ rules [\"a\",\"b\"] -> [\"b\",\"a\"]\n↕ categories\n",
		},
		{
			name: "hidden scalar and added object with hidden secret",
			diff: api.PolicyDiff{
				Changes: []api.PolicyDiffEntry{
					{Section: "web.headers", ID: "X-Org (a.example)", Field: "value", Kind: api.PolicyDiffChanged, Hidden: true},
					{Section: "web.headers", ID: "X-Org (b.example)", Kind: api.PolicyDiffAdded, New: json.RawMessage(`{"name":"X-Org","value":null}`), Hidden: true},
				},
			},
			want: strings.Join([]string{
				"~ web.headers[X-Org (a.example)] value (hidden)",
				`+ web.headers[X-Org (b.example)] (not set) -> {"name":"X-Org","value":null} (hidden)`,
			}, "\n") + "\n",
		},
		{
			name: "lists with added, removed, and more counts",
			diff: api.PolicyDiff{
				Changes: []api.PolicyDiffEntry{
					{
						Section:      "rules",
						ID:           "a",
						Field:        "match.domains",
						Kind:         api.PolicyDiffChanged,
						Added:        []string{"z.example"},
						AddedCount:   1,
						Removed:      []string{"x.example"},
						RemovedCount: 1,
					},
					{
						Section:      "decideBlockDomains",
						Kind:         api.PolicyDiffChanged,
						Added:        []string{"a.example", "b.example"},
						AddedCount:   7,
						Removed:      []string{"c.example"},
						RemovedCount: 3,
					},
				},
			},
			want: strings.Join([]string{
				"~ rules[a] match.domains +z.example -x.example",
				"~ decideBlockDomains +a.example +b.example (and 5 more) -c.example (and 2 more)",
			}, "\n") + "\n",
		},
		{
			name: "omitted count plural",
			diff: api.PolicyDiff{
				Changes: []api.PolicyDiffEntry{
					{Section: "lockdown", Kind: api.PolicyDiffChanged, New: json.RawMessage("true")},
				},
				Omitted: 6,
			},
			want: "~ lockdown (not set) -> true\n... 6 more changes omitted\n",
		},
		{
			name: "omitted count singular",
			diff: api.PolicyDiff{
				Changes: []api.PolicyDiffEntry{
					{Section: "lockdown", Kind: api.PolicyDiffChanged, New: json.RawMessage("true")},
				},
				Omitted: 1,
			},
			want: "~ lockdown (not set) -> true\n... 1 more change omitted\n",
		},
		{
			name: "escape sequences in values and identifiers",
			diff: api.PolicyDiff{
				Changes: []api.PolicyDiffEntry{
					{
						Section: "rules\x1b[31m",
						ID:      "r\x1b[2J",
						Field:   "description\t",
						Kind:    api.PolicyDiffChanged,
						Old:     json.RawMessage("\"old\x1b[31m\""),
						New:     json.RawMessage("\"new\u009b31m\""),
					},
					{
						Section:      "categories",
						Kind:         api.PolicyDiffChanged,
						Added:        []string{"bad\x1b[31m"},
						AddedCount:   1,
						Removed:      []string{"old\u009b2J"},
						RemovedCount: 1,
					},
				},
			},
			want: strings.Join([]string{
				`~ "rules\x1b[31m"["r\x1b[2J"] "description\t" "\"old\x1b[31m\"" -> "\"new\u009b31m\""`,
				`~ categories +"bad\x1b[31m" -"old\u009b2J"`,
			}, "\n") + "\n",
			wantNoRaw: []string{"\x1b", "\u009b", "\t"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := writePolicyDiff(&buf, tt.diff); err != nil {
				t.Fatalf("writePolicyDiff: %v", err)
			}
			got := buf.String()
			if got != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
			for _, bad := range tt.wantNoRaw {
				if strings.Contains(got, bad) {
					t.Errorf("output contains raw control sequence %q:\n%q", bad, got)
				}
			}
		})
	}
}

func TestPolicyRestore(t *testing.T) {
	sampleDiff := api.PolicyDiff{
		From: 5,
		To:   3,
		Changes: []api.PolicyDiffEntry{
			{Section: "lockdown", Kind: api.PolicyDiffChanged, Old: json.RawMessage("true")},
		},
	}

	tests := []struct {
		name           string
		args           []string
		restoreErr     error
		wantCalls      []string
		wantMatch      string
		wantNote       string
		wantStdout     string
		wantStderr     []string
		wantErrContain string
	}{
		{
			name: "without -yes shows diff and stops with exit 0",
			args: []string{"-tenant", "acme", "-version", "3"},
			wantCalls: []string{
				"GET /v1/admin/tenants/acme/policy",
				"GET /v1/admin/tenants/acme/policy/versions?limit=1",
				"GET /v1/admin/tenants/acme/policy/diff?from=5&to=3",
			},
			wantStderr: []string{
				"~ lockdown true -> (not set)",
				"nothing restored; run again with -yes to restore version 3",
			},
		},
		{
			name: "with -yes sends If-Match and restores",
			args: []string{"-tenant", "acme", "-version", "3", "-note", "undo bad change", "-yes"},
			wantCalls: []string{
				"GET /v1/admin/tenants/acme/policy",
				"GET /v1/admin/tenants/acme/policy/versions?limit=1",
				"GET /v1/admin/tenants/acme/policy/diff?from=5&to=3",
				"POST /v1/admin/tenants/acme/policy/versions/3/restore",
			},
			wantMatch:  `"etag-v5"`,
			wantNote:   "undo bad change",
			wantStdout: "version 3 restored as version 6\n",
			wantStderr: []string{"~ lockdown true -> (not set)"},
		},
		{
			name:       "412 explains policy changed in the meantime",
			args:       []string{"-tenant", "acme", "-version", "3", "-yes"},
			restoreErr: &apiError{status: http.StatusPreconditionFailed, msg: "the policy changed since it was read"},
			wantCalls: []string{
				"GET /v1/admin/tenants/acme/policy",
				"GET /v1/admin/tenants/acme/policy/versions?limit=1",
				"GET /v1/admin/tenants/acme/policy/diff?from=5&to=3",
				"POST /v1/admin/tenants/acme/policy/versions/3/restore",
			},
			wantMatch:      `"etag-v5"`,
			wantStderr:     []string{"~ lockdown true -> (not set)"},
			wantErrContain: "the policy changed in the meantime",
		},
		{
			name:           "missing -version fails before requests",
			args:           []string{"-tenant", "acme"},
			wantErrContain: "-version is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotRestore api.PolicyRestore
			d := &fakePolicyDoer{
				handler: func(method, path, _ string, in any) (any, string, error) {
					switch {
					case method == http.MethodGet && path == "/v1/admin/tenants/acme/policy":
						return api.TenantPolicy{}, `"etag-v5"`, nil
					case method == http.MethodGet && strings.HasPrefix(path, "/v1/admin/tenants/acme/policy/versions"):
						return api.PolicyVersions{
							Versions: []api.PolicyVersion{{Version: 5, Current: true}},
						}, "", nil
					case method == http.MethodGet && strings.HasPrefix(path, "/v1/admin/tenants/acme/policy/diff"):
						return sampleDiff, "", nil
					case method == http.MethodPost && strings.HasSuffix(path, "/restore"):
						gotRestore = in.(api.PolicyRestore)
						if tt.restoreErr != nil {
							return nil, "", tt.restoreErr
						}
						return api.PolicyVersion{Version: 6, Origin: api.PolicyOriginRestore, RestoredFrom: 3, Current: true}, `"etag-v6"`, nil
					default:
						t.Fatalf("unexpected request: %s %s", method, path)
						return nil, "", nil
					}
				},
			}

			var stdout, stderr bytes.Buffer
			err := policyRestore(context.Background(), d, tt.args, &stdout, &stderr)
			if tt.wantErrContain != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErrContain) {
					t.Fatalf("err = %v, want %q", err, tt.wantErrContain)
				}
			} else if err != nil {
				t.Fatalf("policyRestore: %v", err)
			}

			gotCalls := make([]string, len(d.calls))
			for i, c := range d.calls {
				gotCalls[i] = c.method + " " + c.path
			}
			if !slices.Equal(gotCalls, tt.wantCalls) {
				t.Fatalf("calls = %v, want %v", gotCalls, tt.wantCalls)
			}
			if tt.wantMatch != "" {
				last := d.calls[len(d.calls)-1]
				if last.match != tt.wantMatch {
					t.Errorf("If-Match = %q, want %q", last.match, tt.wantMatch)
				}
				if gotRestore.Note != tt.wantNote {
					t.Errorf("restore note = %q, want %q", gotRestore.Note, tt.wantNote)
				}
			}
			if stdout.String() != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.wantStdout)
			}
			for _, want := range tt.wantStderr {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("stderr missing %q:\n%s", want, stderr.String())
				}
			}
		})
	}
}

func TestPolicySetNote(t *testing.T) {
	policyFile := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(policyFile, []byte(`{"defaultAction":"allow","decideDefault":"block"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		args      []string
		wantPath  string
		wantErr   string
		wantCalls int
	}{
		{
			name:      "without note",
			args:      []string{"-tenant", "acme", "-f", policyFile},
			wantPath:  "/v1/admin/tenants/acme/policy",
			wantCalls: 1,
		},
		{
			name:      "with note URL encoded",
			args:      []string{"-tenant", "acme", "-f", policyFile, "-note", "allow CRM & ERP"},
			wantPath:  "/v1/admin/tenants/acme/policy?note=allow+CRM+%26+ERP",
			wantCalls: 1,
		},
		{
			name:      "with empty note omits query",
			args:      []string{"-tenant", "acme", "-f", policyFile, "-note", ""},
			wantPath:  "/v1/admin/tenants/acme/policy",
			wantCalls: 1,
		},
		{
			name:      "missing -f",
			args:      []string{"-tenant", "acme"},
			wantErr:   "-f is required",
			wantCalls: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakePolicyDoer{}
			var stderr bytes.Buffer
			err := runPolicySet(context.Background(), d, tt.args, &stderr)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("runPolicySet: %v", err)
			}
			if len(d.calls) != tt.wantCalls {
				t.Fatalf("calls = %+v, want %d", d.calls, tt.wantCalls)
			}
			if tt.wantCalls > 0 {
				if d.calls[0].method != http.MethodPut || d.calls[0].path != tt.wantPath {
					t.Fatalf("call[0] = %+v, want PUT %s", d.calls[0], tt.wantPath)
				}
			}
		})
	}
}
