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
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// deviceReturnCmd manages how long expired devices and Connectors return by themselves (ADR-0074).
func deviceReturnCmd(ctx context.Context, g *globals, args []string) error {
	return runDeviceReturnCmd(ctx, g, args, os.Stdout, os.Stderr)
}

func runDeviceReturnCmd(ctx context.Context, g apiDoer, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("device-return get|set")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("device-return "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := tenantFlag(fs)
	switch sub {
	case "get":
		if err := fs.Parse(args); err != nil {
			return err
		}
		var s api.DeviceReturnSettings
		if err := g.do(ctx, http.MethodGet, deviceReturnPath(*tenant), nil, &s); err != nil {
			return err
		}
		printDeviceReturn(stdout, s.WindowDays)
		return nil
	case "set":
		days := fs.Int("days", 0, fmt.Sprintf("days after certificate expiry (0 to %d)", api.MaxReturnWindowDays))
		if err := fs.Parse(args); err != nil {
			return err
		}
		setDays := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "days" {
				setDays = true
			}
		})
		if !setDays {
			return errors.New("device-return set: -days is required")
		}
		if *days < 0 || *days > api.MaxReturnWindowDays {
			return fmt.Errorf("device-return set: -days must be between 0 and %d", api.MaxReturnWindowDays)
		}
		var out api.DeviceReturnSettings
		if err := g.do(ctx, http.MethodPut, deviceReturnPath(*tenant), api.DeviceReturnSettings{WindowDays: *days}, &out); err != nil {
			return err
		}
		printDeviceReturn(stdout, out.WindowDays)
		return nil
	default:
		return fmt.Errorf("unknown device-return command %q (get|set)", sub)
	}
}

func deviceReturnPath(tenant string) string {
	return "/v1/admin/tenants/" + url.PathEscape(tenant) + "/device-return"
}

func printDeviceReturn(w io.Writer, days int) {
	if days == 0 {
		fmt.Fprintln(w, "window 0 days (every return needs a sign-in or a readmission)")
		return
	}
	fmt.Fprintf(w, "window %d days\n", days)
}

// readmitCmd allows an expired device, Connector or isolation node to return once (ADR-0074).
func readmitCmd(ctx context.Context, g *globals, args []string) error {
	return runReadmitCmd(ctx, g, args, os.Stdout, os.Stderr)
}

func runReadmitCmd(ctx context.Context, g apiDoer, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("readmit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := tenantFlag(fs)
	device := fs.String("device", "", "device ID")
	connector := fs.String("connector", "", "connector ID")
	node := fs.String("isolation-node", "", "isolation node ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	n := 0
	if *device != "" {
		n++
	}
	if *connector != "" {
		n++
	}
	if *node != "" {
		n++
	}
	if n != 1 {
		return errors.New("exactly one of -device, -connector or -isolation-node is required")
	}
	var path string
	switch {
	case *device != "":
		path = "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/devices/" + url.PathEscape(*device) + "/readmit"
	case *connector != "":
		path = "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/connectors/" + url.PathEscape(*connector) + "/readmit"
	case *node != "":
		path = "/v1/admin/isolation-nodes/" + url.PathEscape(*node) + "/readmit"
	}
	var r api.Readmission
	if err := g.do(ctx, http.MethodPost, path, nil, &r); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "readmitted until %s; it can return once\n", r.Until.Local().Format(time.DateTime))
	return nil
}

// returnState formats an identity's expired-certificate return state for list tables.
func returnState(r api.ReturnInfo) string {
	switch {
	case !r.ReadmittedUntil.IsZero():
		return "readmitted"
	case !r.ReturnAskedAt.IsZero():
		return "waiting"
	default:
		return "-"
	}
}
