package policy

import (
	"errors"
	"testing"
)

func TestIsolationDownloads(t *testing.T) {
	for _, tc := range []struct {
		name string
		web  WebPolicy
		want bool
		bad  bool
	}{
		{name: "default", web: WebPolicy{Inspect: true}},
		{name: "off", web: WebPolicy{Isolation: IsolationPolicy{Downloads: "off"}}},
		{name: "on", web: WebPolicy{Inspect: true, Isolation: IsolationPolicy{Downloads: "safe-copy"}}, want: true},
		{name: "no inspection", web: WebPolicy{Isolation: IsolationPolicy{Downloads: "safe-copy"}}, bad: true},
		{name: "unknown", web: WebPolicy{Inspect: true, Isolation: IsolationPolicy{Downloads: "original"}}, bad: true},
	} {
		c, err := Compile(mcpSnapshot(tc.web))
		var ve *ValidationError
		if tc.bad != (errors.As(err, &ve) && ve.Field == "web.isolation.downloads") {
			t.Errorf("%s: %v", tc.name, err)
		}
		if err == nil && c.SafeCopies() != tc.want {
			t.Errorf("%s: SafeCopies %v", tc.name, c.SafeCopies())
		}
	}
	var none *Compiled
	if none.SafeCopies() {
		t.Error("no policy allows safe copies")
	}
}
