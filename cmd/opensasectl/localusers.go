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

// localUserCmd manages tenant-local password + TOTP accounts (ADR-0061).
func localUserCmd(ctx context.Context, g *globals, args []string) error {
	return runLocalUserCmd(ctx, g, args, os.Stdout, os.Stderr)
}

func runLocalUserCmd(ctx context.Context, g apiDoer, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("local-user add|list|set|reset|rm")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("local-user "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := tenantFlag(fs)

	switch sub {
	case "add":
		email := fs.String("email", "", "user email address")
		name := fs.String("name", "", "display name")
		role := fs.String("role", "", "portal role: admin | policy-editor | viewer")
		devices := fs.Bool("devices", false, "allow device enrolment")
		rawCIDRs := fs.String("cidrs", "", "comma-separated allowed CIDRs")
		rawCountries := fs.String("countries", "", "comma-separated allowed ISO alpha-2 country codes")
		if err := fs.Parse(args); err != nil {
			return err
		}
		trimmedEmail := strings.TrimSpace(*email)
		if trimmedEmail == "" {
			return errors.New("-email is required")
		}
		portalRole, err := parseLocalUserRole(*role)
		if err != nil {
			return err
		}
		req := api.LocalUserRequest{
			Email:            trimmedEmail,
			Name:             strings.TrimSpace(*name),
			PortalRole:       portalRole,
			Devices:          *devices,
			AllowedCIDRs:     nonNilStrings(parseCSV(*rawCIDRs)),
			AllowedCountries: nonNilStrings(parseCSV(*rawCountries)),
		}
		var setup api.LocalUserSetup
		if err := g.do(ctx, http.MethodPost, localUsersPath(*tenant), req, &setup); err != nil {
			return err
		}
		printLocalUserSetup(stdout, setup)
		return nil

	case "list":
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(args); err != nil {
			return err
		}
		var users []api.LocalUser
		if err := g.do(ctx, http.MethodGet, localUsersPath(*tenant), nil, &users); err != nil {
			return err
		}
		if *asJSON {
			if users == nil {
				users = []api.LocalUser{}
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(users)
		}
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tEMAIL\tROLE\tDEVICES\tSTATE\tNETWORKS\tCOUNTRIES")
		for _, u := range users {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%t\t%s\t%s\t%s\n",
				u.ID, u.Email, dash(u.PortalRole), u.Devices, dash(u.State),
				dash(strings.Join(u.AllowedCIDRs, ",")),
				dash(strings.Join(u.AllowedCountries, ",")))
		}
		return tw.Flush()

	case "set":
		id := fs.String("id", "", "local user ID")
		role := fs.String("role", "", "portal role: admin | policy-editor | viewer | none")
		devices := fs.Bool("devices", false, "allow device enrolment (-devices=false turns it off)")
		rawCIDRs := fs.String("cidrs", "", "comma-separated allowed CIDRs (empty clears)")
		rawCountries := fs.String("countries", "", "comma-separated allowed ISO alpha-2 country codes (empty clears)")
		disabled := fs.Bool("disabled", false, "disable the account (-disabled=false enables it)")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if *id == "" {
			return errors.New("-id is required")
		}
		var setRole, setDevices, setCIDRs, setCountries, setDisabled bool
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "role":
				setRole = true
			case "devices":
				setDevices = true
			case "cidrs":
				setCIDRs = true
			case "countries":
				setCountries = true
			case "disabled":
				setDisabled = true
			}
		})
		if !setRole && !setDevices && !setCIDRs && !setCountries && !setDisabled {
			return errors.New("at least one of -role, -devices, -cidrs, -countries or -disabled is required")
		}
		var newRole string
		if setRole {
			var err error
			newRole, err = parseLocalUserRole(*role)
			if err != nil {
				return err
			}
		}

		path := localUsersPath(*tenant) + "/" + url.PathEscape(*id)
		var cur api.LocalUser
		if err := g.do(ctx, http.MethodGet, path, nil, &cur); err != nil {
			return err
		}
		req := api.LocalUserRequest{
			PortalRole:       cur.PortalRole,
			Devices:          cur.Devices,
			AllowedCIDRs:     nonNilStrings(cur.AllowedCIDRs),
			AllowedCountries: nonNilStrings(cur.AllowedCountries),
			Disabled:         cur.Disabled,
		}
		if setRole {
			req.PortalRole = newRole
		}
		if setDevices {
			req.Devices = *devices
		}
		if setCIDRs {
			req.AllowedCIDRs = nonNilStrings(parseCSV(*rawCIDRs))
		}
		if setCountries {
			req.AllowedCountries = nonNilStrings(parseCSV(*rawCountries))
		}
		if setDisabled {
			req.Disabled = *disabled
		}
		var out api.LocalUser
		if err := g.do(ctx, http.MethodPut, path, req, &out); err != nil {
			return err
		}
		return printLocalUser(stdout, out)

	case "reset":
		id := fs.String("id", "", "local user ID")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if *id == "" {
			return errors.New("-id is required")
		}
		path := localUsersPath(*tenant) + "/" + url.PathEscape(*id) + "/reset"
		var setup api.LocalUserSetup
		if err := g.do(ctx, http.MethodPost, path, nil, &setup); err != nil {
			return err
		}
		printLocalUserSetup(stdout, setup)
		return nil

	case "rm":
		id := fs.String("id", "", "local user ID")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if *id == "" {
			return errors.New("-id is required")
		}
		path := localUsersPath(*tenant) + "/" + url.PathEscape(*id)
		if err := g.do(ctx, http.MethodDelete, path, nil, nil); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "local user %s removed\n", *id)
		return nil
	}
	return fmt.Errorf("unknown local-user command %q", sub)
}

func localUsersPath(tenant string) string {
	return "/v1/admin/tenants/" + url.PathEscape(tenant) + "/local-users"
}

func parseLocalUserRole(raw string) (string, error) {
	role := strings.TrimSpace(raw)
	switch role {
	case "", "none":
		return "", nil
	case api.TenantRoleAdmin, api.TenantRolePolicyEditor, api.TenantRoleViewer:
		return role, nil
	default:
		return "", fmt.Errorf("invalid -role %q (want admin, policy-editor, viewer or none)", raw)
	}
}

func nonNilStrings(ss []string) []string {
	if ss == nil {
		return []string{}
	}
	return ss
}

func printLocalUserSetup(w io.Writer, s api.LocalUserSetup) {
	fmt.Fprintf(w, "ID: %s\n", s.User.ID)
	fmt.Fprintln(w, s.SetupURL)
	fmt.Fprintf(w, "Send this link to the user; it works once and expires at %s\n", s.ExpiresAt.Format(time.RFC3339))
}

func printLocalUser(w io.Writer, u api.LocalUser) error {
	fmt.Fprintf(w, "ID:        %s\n", u.ID)
	fmt.Fprintf(w, "Email:     %s\n", u.Email)
	if u.Name != "" {
		fmt.Fprintf(w, "Name:      %s\n", u.Name)
	}
	fmt.Fprintf(w, "Role:      %s\n", dash(u.PortalRole))
	fmt.Fprintf(w, "Devices:   %t\n", u.Devices)
	fmt.Fprintf(w, "State:     %s\n", dash(u.State))
	fmt.Fprintf(w, "Networks:  %s\n", dash(strings.Join(u.AllowedCIDRs, ", ")))
	fmt.Fprintf(w, "Countries: %s\n", dash(strings.Join(u.AllowedCountries, ", ")))
	return nil
}
