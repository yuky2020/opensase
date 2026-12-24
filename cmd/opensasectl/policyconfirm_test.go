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

func TestConfirmWithinBounds(t *testing.T) {
	tests := []struct {
		name    string
		dur     time.Duration
		want    int
		wantErr string
	}{
		{name: "zero is off", dur: 0, want: 0},
		{name: "negative rejected", dur: -time.Minute, wantErr: "between 1m and 1h"},
		{name: "sub-second rejected", dur: 500 * time.Millisecond, wantErr: "between 1m and 1h"},
		{name: "59s too short", dur: 59 * time.Second, wantErr: "between 1m and 1h"},
		{name: "1m lower bound", dur: time.Minute, want: 60},
		{name: "10m", dur: 10 * time.Minute, want: 600},
		{name: "non-whole seconds rejected", dur: time.Minute + 500*time.Millisecond, wantErr: "whole seconds"},
		{name: "59m59s", dur: 59*time.Minute + 59*time.Second, want: 3599},
		{name: "1h upper bound", dur: time.Hour, want: 3600},
		{name: "1h1s too long", dur: time.Hour + time.Second, wantErr: "between 1m and 1h"},
		{name: "2h too long", dur: 2 * time.Hour, wantErr: "between 1m and 1h"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := confirmWithinSeconds(tt.dur)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("confirmWithinSeconds(%v): %v", tt.dur, err)
			}
			if got != tt.want {
				t.Errorf("got %d, want %d", got, tt.want)
			}
		})
	}
}

func TestPolicySetConfirmWithin(t *testing.T) {
	policyFile := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(policyFile, []byte(`{"defaultAction":"allow","decideDefault":"block"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Date(2026, 12, 24, 20, 10, 0, 0, time.UTC)

	tests := []struct {
		name           string
		args           []string
		putErr         error
		pending        api.PolicyPending
		wantCalls      []string
		wantStderr     []string
		wantErrContain string
	}{
		{
			name:           "below 1m refused before any request",
			args:           []string{"-tenant", "acme", "-f", policyFile, "-confirm-within", "59s"},
			wantErrContain: "between 1m and 1h",
		},
		{
			name:           "above 1h refused before any request",
			args:           []string{"-tenant", "acme", "-f", policyFile, "-confirm-within", "1h1s"},
			wantErrContain: "between 1m and 1h",
		},
		{
			name:           "fractional seconds refused before any request",
			args:           []string{"-tenant", "acme", "-f", policyFile, "-confirm-within", "1m500ms"},
			wantErrContain: "whole seconds",
		},
		{
			name: "zero is off and does not query pending",
			args: []string{"-tenant", "acme", "-f", policyFile, "-confirm-within", "0"},
			wantCalls: []string{
				"PUT /v1/admin/tenants/acme/policy",
			},
			wantStderr: []string{"policy applied to tenant acme"},
		},
		{
			name: "10m sends confirmWithin and prints confirm command and deadline",
			args: []string{"-tenant", "acme", "-f", policyFile, "-confirm-within", "10m"},
			pending: api.PolicyPending{
				Version:  3,
				RevertTo: 2,
				Deadline: deadline,
				Seconds:  600,
			},
			wantCalls: []string{
				"PUT /v1/admin/tenants/acme/policy?confirmWithin=600",
				"GET /v1/admin/tenants/acme/policy/pending",
			},
			wantStderr: []string{
				"version 3 will be undone at 2026-12-24T20:10:00Z (10m0s left) unless confirmed: opensasectl policy confirm -tenant acme -version 3",
			},
		},
		{
			name: "note and confirmWithin sent together",
			args: []string{"-tenant", "acme", "-f", policyFile, "-note", "risky rule", "-confirm-within", "10m"},
			pending: api.PolicyPending{
				Version:  3,
				RevertTo: 2,
				Deadline: deadline,
				Seconds:  600,
			},
			wantCalls: []string{
				"PUT /v1/admin/tenants/acme/policy?confirmWithin=600&note=risky+rule",
				"GET /v1/admin/tenants/acme/policy/pending",
			},
			wantStderr: []string{
				"opensasectl policy confirm -tenant acme -version 3",
			},
		},
		{
			name:    "version 0 means nothing changed and nothing waits",
			args:    []string{"-tenant", "acme", "-f", policyFile, "-confirm-within", "10m"},
			pending: api.PolicyPending{},
			wantCalls: []string{
				"PUT /v1/admin/tenants/acme/policy?confirmWithin=600",
				"GET /v1/admin/tenants/acme/policy/pending",
			},
			wantStderr: []string{
				"policy did not change; nothing waits for confirmation",
			},
		},
		{
			name:   "409 conflict passed through with message",
			args:   []string{"-tenant", "acme", "-f", policyFile, "-confirm-within", "10m"},
			putErr: &apiError{status: http.StatusConflict, msg: "another policy change waits for confirmation"},
			wantCalls: []string{
				"PUT /v1/admin/tenants/acme/policy?confirmWithin=600",
			},
			wantErrContain: "HTTP 409: another policy change waits for confirmation",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakePolicyDoer{
				handler: func(method, path, _ string, _ any) (any, string, error) {
					switch {
					case method == http.MethodPut:
						return nil, "", tt.putErr
					case method == http.MethodGet && strings.HasSuffix(path, "/pending"):
						return tt.pending, "", nil
					default:
						t.Fatalf("unexpected call: %s %s", method, path)
						return nil, "", nil
					}
				},
			}
			var stderr bytes.Buffer
			err := runPolicySet(context.Background(), d, tt.args, &stderr)
			if tt.wantErrContain != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErrContain) {
					t.Fatalf("err = %v, want %q", err, tt.wantErrContain)
				}
			} else if err != nil {
				t.Fatalf("runPolicySet: %v", err)
			}

			gotCalls := make([]string, len(d.calls))
			for i, c := range d.calls {
				gotCalls[i] = c.method + " " + c.path
			}
			if !slices.Equal(gotCalls, tt.wantCalls) {
				t.Fatalf("calls = %v, want %v", gotCalls, tt.wantCalls)
			}
			for _, want := range tt.wantStderr {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("stderr missing %q:\n%s", want, stderr.String())
				}
			}
		})
	}
}

func TestPolicyRestoreConfirmWithin(t *testing.T) {
	deadline := time.Date(2026, 12, 24, 20, 15, 0, 0, time.UTC)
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
		pending        api.PolicyPending
		wantCalls      []string
		wantConfirmSec int
		wantStdout     string
		wantStderr     []string
		wantErrContain string
	}{
		{
			name:           "invalid confirm-within fails before requests",
			args:           []string{"-tenant", "acme", "-version", "3", "-confirm-within", "30s", "-yes"},
			wantErrContain: "between 1m and 1h",
		},
		{
			name:           "non-whole seconds fails before requests",
			args:           []string{"-tenant", "acme", "-version", "3", "-confirm-within", "2m250ms", "-yes"},
			wantErrContain: "whole seconds",
		},
		{
			name: "confirm-within 15m sends body field and prints confirm command",
			args: []string{"-tenant", "acme", "-version", "3", "-note", "try old", "-confirm-within", "15m", "-yes"},
			pending: api.PolicyPending{
				Version:  6,
				RevertTo: 5,
				Deadline: deadline,
				Seconds:  900,
			},
			wantCalls: []string{
				"GET /v1/admin/tenants/acme/policy",
				"GET /v1/admin/tenants/acme/policy/versions?limit=1",
				"GET /v1/admin/tenants/acme/policy/diff?from=5&to=3",
				"POST /v1/admin/tenants/acme/policy/versions/3/restore",
				"GET /v1/admin/tenants/acme/policy/pending",
			},
			wantConfirmSec: 900,
			wantStdout:     "version 3 restored as version 6\n",
			wantStderr: []string{
				"version 6 will be undone at 2026-12-24T20:15:00Z (15m0s left) unless confirmed: opensasectl policy confirm -tenant acme -version 6",
			},
		},
		{
			name:    "version 0 after restore says nothing changed",
			args:    []string{"-tenant", "acme", "-version", "3", "-confirm-within", "15m", "-yes"},
			pending: api.PolicyPending{},
			wantCalls: []string{
				"GET /v1/admin/tenants/acme/policy",
				"GET /v1/admin/tenants/acme/policy/versions?limit=1",
				"GET /v1/admin/tenants/acme/policy/diff?from=5&to=3",
				"POST /v1/admin/tenants/acme/policy/versions/3/restore",
				"GET /v1/admin/tenants/acme/policy/pending",
			},
			wantConfirmSec: 900,
			wantStdout:     "version 3 restored as version 6\n",
			wantStderr: []string{
				"policy did not change; nothing waits for confirmation",
			},
		},
		{
			name:       "409 conflict passed through with message",
			args:       []string{"-tenant", "acme", "-version", "3", "-confirm-within", "15m", "-yes"},
			restoreErr: &apiError{status: http.StatusConflict, msg: "another policy change waits for confirmation"},
			wantCalls: []string{
				"GET /v1/admin/tenants/acme/policy",
				"GET /v1/admin/tenants/acme/policy/versions?limit=1",
				"GET /v1/admin/tenants/acme/policy/diff?from=5&to=3",
				"POST /v1/admin/tenants/acme/policy/versions/3/restore",
			},
			wantConfirmSec: 900,
			wantErrContain: "HTTP 409: another policy change waits for confirmation",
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
					case method == http.MethodGet && strings.HasSuffix(path, "/pending"):
						return tt.pending, "", nil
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
			if tt.wantConfirmSec > 0 && gotRestore.ConfirmWithin != tt.wantConfirmSec {
				t.Errorf("confirmWithin = %d, want %d", gotRestore.ConfirmWithin, tt.wantConfirmSec)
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

func TestPolicyPending(t *testing.T) {
	cet := time.FixedZone("CET", 3600)
	deadline := time.Date(2026, 12, 24, 21, 0, 0, 0, cet) // 20:00:00Z

	tests := []struct {
		name      string
		args      []string
		resp      api.PolicyPending
		wantOut   []string
		wantNoRaw []string
	}{
		{
			name:    "no waiting change",
			args:    []string{"-tenant", "acme"},
			resp:    api.PolicyPending{},
			wantOut: []string{"no policy change waits for confirmation\n"},
		},
		{
			name: "waiting change",
			args: []string{"-tenant", "acme"},
			resp: api.PolicyPending{
				Version:  4,
				RevertTo: 3,
				Deadline: deadline,
				Seconds:  590,
				Actor:    "token:ed-1",
				Note:     "tighten egress",
			},
			wantOut: []string{
				"Version:    4",
				"Author:     token:ed-1",
				"Note:       tighten egress",
				"Time left:  9m50s (until 2026-12-24T20:00:00Z)",
				"Reverts to: 3",
			},
		},
		{
			name: "waiting change without actor or note",
			args: []string{"-tenant", "acme"},
			resp: api.PolicyPending{
				Version:  4,
				RevertTo: 3,
				Deadline: deadline,
				Seconds:  60,
			},
			wantOut: []string{
				"Author:     -",
				"Note:       -",
				"Time left:  1m0s",
			},
		},
		{
			name: "json with waiting change",
			args: []string{"-tenant", "acme", "-json"},
			resp: api.PolicyPending{
				Version:  4,
				RevertTo: 3,
				Deadline: deadline.UTC(),
				Seconds:  590,
				Actor:    "token:ed-1",
				Note:     "tighten egress",
			},
			wantOut: []string{
				`"version": 4`,
				`"revertTo": 3`,
				`"seconds": 590`,
				`"actor": "token:ed-1"`,
				`"note": "tighten egress"`,
			},
		},
		{
			name:    "json with no waiting change",
			args:    []string{"-tenant", "acme", "-json"},
			resp:    api.PolicyPending{},
			wantOut: []string{`"version": 0`},
		},
		{
			name: "escape sequences in actor and note",
			args: []string{"-tenant", "acme"},
			resp: api.PolicyPending{
				Version:  4,
				RevertTo: 3,
				Deadline: deadline,
				Seconds:  120,
				Actor:    "token:\x1b[31mbad",
				Note:     "note\x1b[31m\t\n\u009b31m",
			},
			wantOut: []string{
				`Author:     "token:\x1b[31mbad"`,
				`Note:       "note\x1b[31m\t\n\u009b31m"`,
			},
			wantNoRaw: []string{"\x1b", "\u009b", "\t"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakePolicyDoer{
				handler: func(method, path, _ string, _ any) (any, string, error) {
					if method != http.MethodGet || path != "/v1/admin/tenants/acme/policy/pending" {
						t.Fatalf("unexpected call: %s %s", method, path)
					}
					return tt.resp, "", nil
				},
			}
			var stdout, stderr bytes.Buffer
			if err := policyPending(context.Background(), d, tt.args, &stdout, &stderr); err != nil {
				t.Fatalf("policyPending: %v", err)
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

func TestPolicyConfirm(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		pending    api.PolicyPending
		postErr    error
		wantCalls  []string
		wantStdout string
		wantErr    string
	}{
		{
			name: "with explicit version",
			args: []string{"-tenant", "acme", "-version", "4"},
			wantCalls: []string{
				"POST /v1/admin/tenants/acme/policy/versions/4/confirm",
			},
			wantStdout: "version 4 confirmed\n",
		},
		{
			name:    "without version uses waiting version",
			args:    []string{"-tenant", "acme"},
			pending: api.PolicyPending{Version: 4, RevertTo: 3},
			wantCalls: []string{
				"GET /v1/admin/tenants/acme/policy/pending",
				"POST /v1/admin/tenants/acme/policy/versions/4/confirm",
			},
			wantStdout: "version 4 confirmed\n",
		},
		{
			name:    "without version when nothing waits returns error",
			args:    []string{"-tenant", "acme"},
			pending: api.PolicyPending{},
			wantCalls: []string{
				"GET /v1/admin/tenants/acme/policy/pending",
			},
			wantErr: "no policy change waits for confirmation",
		},
		{
			name:    "explicit zero version rejected",
			args:    []string{"-tenant", "acme", "-version", "0"},
			wantErr: "-version must be a positive version number",
		},
		{
			name:    "409 conflict passed on with server message",
			args:    []string{"-tenant", "acme", "-version", "4"},
			postErr: &apiError{status: http.StatusConflict, msg: "policy version 4 does not wait for confirmation: it was already confirmed or undone"},
			wantCalls: []string{
				"POST /v1/admin/tenants/acme/policy/versions/4/confirm",
			},
			wantErr: "HTTP 409: policy version 4 does not wait for confirmation: it was already confirmed or undone",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakePolicyDoer{
				handler: func(method, path, _ string, _ any) (any, string, error) {
					switch {
					case method == http.MethodGet && strings.HasSuffix(path, "/pending"):
						return tt.pending, "", nil
					case method == http.MethodPost && strings.HasSuffix(path, "/confirm"):
						return nil, "", tt.postErr
					default:
						t.Fatalf("unexpected call: %s %s", method, path)
						return nil, "", nil
					}
				},
			}
			var stdout, stderr bytes.Buffer
			err := policyConfirm(context.Background(), d, tt.args, &stdout, &stderr)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("policyConfirm: %v", err)
			}

			gotCalls := make([]string, len(d.calls))
			for i, c := range d.calls {
				gotCalls[i] = c.method + " " + c.path
			}
			if !slices.Equal(gotCalls, tt.wantCalls) {
				t.Fatalf("calls = %v, want %v", gotCalls, tt.wantCalls)
			}
			if stdout.String() != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.wantStdout)
			}
		})
	}
}

func TestPolicyRevert(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		pending    api.PolicyPending
		reverted   api.PolicyVersion
		postErr    error
		wantCalls  []string
		wantStdout string
		wantErr    string
	}{
		{
			name:     "with explicit version",
			args:     []string{"-tenant", "acme", "-version", "4"},
			reverted: api.PolicyVersion{Version: 5, Origin: api.PolicyOriginRevert, RestoredFrom: 3, Current: true},
			wantCalls: []string{
				"POST /v1/admin/tenants/acme/policy/versions/4/revert",
			},
			wantStdout: "version 4 undone; version 5 is in force\n",
		},
		{
			name:     "without version uses waiting version",
			args:     []string{"-tenant", "acme"},
			pending:  api.PolicyPending{Version: 4, RevertTo: 3},
			reverted: api.PolicyVersion{Version: 5, Origin: api.PolicyOriginRevert, RestoredFrom: 3, Current: true},
			wantCalls: []string{
				"GET /v1/admin/tenants/acme/policy/pending",
				"POST /v1/admin/tenants/acme/policy/versions/4/revert",
			},
			wantStdout: "version 4 undone; version 5 is in force\n",
		},
		{
			name:    "without version when nothing waits returns error",
			args:    []string{"-tenant", "acme"},
			pending: api.PolicyPending{},
			wantCalls: []string{
				"GET /v1/admin/tenants/acme/policy/pending",
			},
			wantErr: "no policy change waits for confirmation",
		},
		{
			name:    "explicit zero version rejected",
			args:    []string{"-tenant", "acme", "-version", "0"},
			wantErr: "-version must be a positive version number",
		},
		{
			name:    "409 conflict passed on with server message",
			args:    []string{"-tenant", "acme", "-version", "4"},
			postErr: &apiError{status: http.StatusConflict, msg: "policy version 4 does not wait for confirmation: it was already confirmed or undone"},
			wantCalls: []string{
				"POST /v1/admin/tenants/acme/policy/versions/4/revert",
			},
			wantErr: "HTTP 409: policy version 4 does not wait for confirmation: it was already confirmed or undone",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakePolicyDoer{
				handler: func(method, path, _ string, _ any) (any, string, error) {
					switch {
					case method == http.MethodGet && strings.HasSuffix(path, "/pending"):
						return tt.pending, "", nil
					case method == http.MethodPost && strings.HasSuffix(path, "/revert"):
						if tt.postErr != nil {
							return nil, "", tt.postErr
						}
						return tt.reverted, "", nil
					default:
						t.Fatalf("unexpected call: %s %s", method, path)
						return nil, "", nil
					}
				},
			}
			var stdout, stderr bytes.Buffer
			err := policyRevert(context.Background(), d, tt.args, &stdout, &stderr)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("policyRevert: %v", err)
			}

			gotCalls := make([]string, len(d.calls))
			for i, c := range d.calls {
				gotCalls[i] = c.method + " " + c.path
			}
			if !slices.Equal(gotCalls, tt.wantCalls) {
				t.Fatalf("calls = %v, want %v", gotCalls, tt.wantCalls)
			}
			if stdout.String() != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.wantStdout)
			}
		})
	}
}
