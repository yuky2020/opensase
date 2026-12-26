package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"text/tabwriter"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// mcpFlowLimit is the most records that the Control Plane returns.
const mcpFlowLimit = 10000

// mcpCmd lists the MCP servers and tools that AI agents used (ADR-0069).
func mcpCmd(ctx context.Context, g apiDoer, args []string, w io.Writer) error {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	tenant := tenantFlag(fs)
	_ = fs.Parse(args)
	var b api.FlowBatch
	if err := g.do(ctx, http.MethodGet, fmt.Sprintf("/v1/admin/tenants/%s/flows?limit=%d", url.PathEscape(*tenant), mcpFlowLimit), nil, &b); err != nil {
		return err
	}
	var ef api.TenantEdgeFeatures
	if err := g.do(ctx, http.MethodGet, fmt.Sprintf("/v1/admin/tenants/%s/edge-features", url.PathEscape(*tenant)), nil, &ef); err != nil {
		return err
	}
	for _, e := range ef.Edges {
		if e.Reporting && !slices.Contains(e.Features, api.EdgeFeatureMCP) {
			fmt.Fprintf(w, "WARNING: Edge %s cannot apply MCP rules: it neither records nor blocks tools. Upgrade it, or start it with web inspection (-inspect-listen).\n", e.EdgeID)
		}
	}
	uses := mcpUses(b.Records)
	if len(uses) == 0 {
		fmt.Fprintf(w, "No MCP servers in the newest %d flow records.\n", len(b.Records))
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tSERVER\tTOOL\tCALLS\tBLOCKED\tWOULD BLOCK\tDEVICES\tLAST SEEN")
	for _, u := range uses {
		server := u.server
		if server == "" {
			server = "(not in policy)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%d\t%d\t%s\n", u.host, server, dash(u.tool), u.calls, u.blocked, u.wouldBlock, len(u.devices), u.last.Local().Format("2006-01-02 15:04"))
	}
	return tw.Flush()
}

type mcpKey struct{ host, server, tool string }

// mcpUse sums the records of one tool; with an empty tool, the other messages of the server.
type mcpUse struct {
	mcpKey
	calls, blocked, wouldBlock int
	devices                    map[string]bool
	last                       time.Time
}

func mcpUses(recs []api.FlowRecord) []*mcpUse {
	byKey := map[mcpKey]*mcpUse{}
	var out []*mcpUse
	for _, r := range recs {
		if r.MCP == nil {
			continue
		}
		k := mcpKey{r.Flow.Domain, r.MCP.Server, r.MCP.Tool}
		u := byKey[k]
		if u == nil {
			u = &mcpUse{mcpKey: k, devices: map[string]bool{}}
			byKey[k] = u
			out = append(out, u)
		}
		u.calls++
		if r.Decision.Action == policy.ActionBlock {
			u.blocked++
		}
		if r.MCP.WouldBlock {
			u.wouldBlock++
		}
		u.devices[r.DeviceID] = true
		if r.Start.After(u.last) {
			u.last = r.Start
		}
	}
	slices.SortFunc(out, func(a, b *mcpUse) int {
		return cmp.Or(cmp.Compare(a.host, b.host), cmp.Compare(a.server, b.server), cmp.Compare(a.tool, b.tool))
	})
	return out
}
