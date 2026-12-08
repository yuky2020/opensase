package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// apiDoer is the subset of *globals used by site commands (and tests).
type apiDoer interface {
	do(ctx context.Context, method, path string, in, out any) error
}

// siteCmd manages branch sites and their active/standby connectors (ADR-0041).
func siteCmd(ctx context.Context, g *globals, args []string) error {
	return runSiteCmd(ctx, g, args, os.Stdout, os.Stderr)
}

func runSiteCmd(ctx context.Context, g apiDoer, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("site list|add|get|set|rm")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("site "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := tenantFlag(fs)

	switch sub {
	case "list":
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(args); err != nil {
			return err
		}
		var sites []api.Site
		if err := g.do(ctx, http.MethodGet, sitesPath(*tenant), nil, &sites); err != nil {
			return err
		}
		if *asJSON {
			if sites == nil {
				sites = []api.Site{}
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(sites)
		}
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tMODE\tSUBNETS\tACTIVE\tCONNECTORS")
		for _, st := range sites {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
				st.ID, st.Name, st.Mode, dash(strings.Join(st.Subnets, ",")),
				dash(st.Active), dash(formatSiteConnectors(st)))
		}
		return tw.Flush()

	case "add":
		name := fs.String("name", "", "site name (1-64 characters)")
		rawSubnets := fs.String("subnets", "", "comma-separated LAN CIDRs (e.g. 10.40.0.0/24,10.41.0.0/24)")
		mode := fs.String("mode", "", "forwarding mode: nat | routed")
		rawConnectors := fs.String("connectors", "", "optional comma-separated device IDs (at most 2)")
		if err := fs.Parse(args); err != nil {
			return err
		}
		trimmedName := strings.TrimSpace(*name)
		if trimmedName == "" {
			return errors.New("-name is required")
		}
		subnets := parseCSV(*rawSubnets)
		if len(subnets) == 0 {
			return errors.New("-subnets is required")
		}
		if *mode != api.SiteModeNAT && *mode != api.SiteModeRouted {
			return errors.New("-mode must be nat or routed")
		}
		connectors := parseCSV(*rawConnectors)
		if len(connectors) > api.MaxSiteConnectors {
			return fmt.Errorf("at most %d connectors are allowed", api.MaxSiteConnectors)
		}
		req := api.Site{
			Name:       trimmedName,
			Subnets:    subnets,
			Mode:       *mode,
			Connectors: connectors,
		}
		var created api.Site
		if err := g.do(ctx, http.MethodPost, sitesPath(*tenant), req, &created); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "site %s (%s, %s) created\n", created.ID, created.Name, created.Mode)
		return nil

	case "get":
		id := fs.String("id", "", "site ID")
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if *id == "" {
			return errors.New("-id is required")
		}
		var st api.Site
		if err := g.do(ctx, http.MethodGet, sitesPath(*tenant)+"/"+url.PathEscape(*id), nil, &st); err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		return printSite(stdout, st)

	case "set":
		id := fs.String("id", "", "site ID")
		name := fs.String("name", "", "site name (1-64 characters)")
		rawSubnets := fs.String("subnets", "", "comma-separated LAN CIDRs")
		mode := fs.String("mode", "", "forwarding mode: nat | routed")
		rawConnectors := fs.String("connectors", "", "comma-separated device IDs (at most 2; empty clears)")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if *id == "" {
			return errors.New("-id is required")
		}
		var setName, setSubnets, setMode, setConnectors bool
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "name":
				setName = true
			case "subnets":
				setSubnets = true
			case "mode":
				setMode = true
			case "connectors":
				setConnectors = true
			}
		})
		if !setName && !setSubnets && !setMode && !setConnectors {
			return errors.New("at least one of -name, -subnets, -mode or -connectors is required")
		}
		if setName && strings.TrimSpace(*name) == "" {
			return errors.New("-name cannot be empty")
		}
		var newSubnets []string
		if setSubnets {
			newSubnets = parseCSV(*rawSubnets)
			if len(newSubnets) == 0 {
				return errors.New("-subnets cannot be empty")
			}
		}
		if setMode && *mode != api.SiteModeNAT && *mode != api.SiteModeRouted {
			return errors.New("-mode must be nat or routed")
		}
		var newConnectors []string
		if setConnectors {
			newConnectors = parseCSV(*rawConnectors)
			if len(newConnectors) > api.MaxSiteConnectors {
				return fmt.Errorf("at most %d connectors are allowed", api.MaxSiteConnectors)
			}
		}

		path := sitesPath(*tenant) + "/" + url.PathEscape(*id)
		var cur api.Site
		if err := g.do(ctx, http.MethodGet, path, nil, &cur); err != nil {
			return err
		}
		req := api.Site{
			Name:       cur.Name,
			Subnets:    cur.Subnets,
			Mode:       cur.Mode,
			Connectors: cur.Connectors,
		}
		if setName {
			req.Name = strings.TrimSpace(*name)
		}
		if setSubnets {
			req.Subnets = newSubnets
		}
		if setMode {
			req.Mode = *mode
		}
		if setConnectors {
			req.Connectors = newConnectors
		}
		var out api.Site
		if err := g.do(ctx, http.MethodPut, path, req, &out); err != nil {
			return err
		}
		return printSite(stdout, out)

	case "rm":
		id := fs.String("id", "", "site ID")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if *id == "" {
			return errors.New("-id is required")
		}
		if err := g.do(ctx, http.MethodDelete, sitesPath(*tenant)+"/"+url.PathEscape(*id), nil, nil); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "site %s removed\n", *id)
		return nil
	}
	return fmt.Errorf("unknown site command %q", sub)
}

func sitesPath(tenant string) string {
	return "/v1/admin/tenants/" + url.PathEscape(tenant) + "/sites"
}

func parseCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func formatSiteConnectors(st api.Site) string {
	if len(st.Status) > 0 {
		parts := make([]string, 0, len(st.Status))
		for _, c := range st.Status {
			label := c.Name
			if label == "" {
				label = c.DeviceID
			}
			state := "offline"
			if c.Online {
				state = "online"
			}
			role := "standby"
			if c.Active {
				role = "active"
			}
			parts = append(parts, fmt.Sprintf("%s(%s,%s)", label, state, role))
		}
		return strings.Join(parts, ",")
	}
	return strings.Join(st.Connectors, ",")
}

func printSite(w io.Writer, st api.Site) error {
	fmt.Fprintf(w, "ID:      %s\n", st.ID)
	fmt.Fprintf(w, "Name:    %s\n", st.Name)
	fmt.Fprintf(w, "Mode:    %s\n", st.Mode)
	fmt.Fprintf(w, "Subnets: %s\n", strings.Join(st.Subnets, ", "))
	fmt.Fprintf(w, "Active:  %s\n", dash(st.Active))
	fmt.Fprintf(w, "Epoch:   %d\n", st.Epoch)
	if len(st.Status) == 0 {
		if len(st.Connectors) > 0 {
			fmt.Fprintf(w, "Connectors: %s\n", strings.Join(st.Connectors, ", "))
		}
		return nil
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "DEVICE\tNAME\tSTATUS\tROLE\tEDGE\tLAST SEEN\tVERSION")
	for _, c := range st.Status {
		status := "offline"
		if c.Online {
			status = "online"
		}
		role := "standby"
		if c.Active {
			role = "active"
		}
		lastSeen := "-"
		if !c.LastSeen.IsZero() {
			lastSeen = c.LastSeen.Local().Format(time.DateTime)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			c.DeviceID, dash(c.Name), status, role, dash(c.EdgeID), lastSeen, dash(c.Version))
	}
	return tw.Flush()
}
