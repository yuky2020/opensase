package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/yuky2020/opensase/pkg/api"
)

// isolationNodesCmd manages isolation nodes (ADR-0059). Super-admin only.
func isolationNodesCmd(ctx context.Context, g *globals, args []string) error {
	return runIsolationNodesCmd(ctx, g, args, os.Stdout, os.Stderr)
}

func runIsolationNodesCmd(ctx context.Context, g apiDoer, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("isolation-nodes add|list|revoke")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("isolation-nodes "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch sub {
	case "add":
		name := fs.String("name", "", "node name")
		edges := fs.String("edges", "", "comma-separated edge IDs the node connects to")
		if err := fs.Parse(args); err != nil {
			return err
		}
		req := api.AdminIsolationNodeRequest{Name: *name}
		for _, e := range strings.Split(*edges, ",") {
			if e = strings.TrimSpace(e); e != "" {
				req.Edges = append(req.Edges, e)
			}
		}
		if req.Name == "" || len(req.Edges) == 0 {
			return errors.New("isolation-nodes add: -name and -edges are required")
		}
		var c api.AdminIsolationNodeCreated
		if err := g.do(ctx, http.MethodPost, "/v1/admin/isolation-nodes", req, &c); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "node             %s\nedges            %s\nprovisioning key %s\n(shown once; valid 24 h; pass it to the isolation node with -provisioning-key-file)\n",
			c.Node.ID, strings.Join(c.Node.Edges, ","), c.ProvisioningKey)
		return nil
	case "list":
		if err := fs.Parse(args); err != nil {
			return err
		}
		var nodes []api.AdminIsolationNode
		if err := g.do(ctx, http.MethodGet, "/v1/admin/isolation-nodes", nil, &nodes); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tEDGES\tSTATE\tCONNECTED\tSESSIONS\tCHROMIUM\tLAST SEEN\tRETURN")
		for _, n := range nodes {
			state := "pending"
			switch {
			case n.Revoked:
				state = "revoked"
			case n.Enrolled:
				state = "enrolled"
			}
			seen := "-"
			if !n.LastSeen.IsZero() {
				seen = n.LastSeen.Format("2006-01-02 15:04:05")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d/%d\t%s\t%s\t%s\n", n.ID, n.Name, strings.Join(n.Edges, ","), state,
				strings.Join(n.EdgesConnected, ","), n.InUse, n.Slots, n.ChromiumVersion, seen, returnState(n.ReturnInfo))
		}
		return tw.Flush()
	case "revoke":
		id := fs.String("id", "", "node ID")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if *id == "" {
			return errors.New("isolation-nodes revoke: -id is required")
		}
		return g.do(ctx, http.MethodPost, "/v1/admin/isolation-nodes/"+url.PathEscape(*id)+"/revoke", nil, nil)
	default:
		return fmt.Errorf("unknown isolation-nodes command %q (add|list|revoke)", sub)
	}
}
