package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

const (
	minConfirmWithin = time.Minute
	maxConfirmWithin = time.Hour
)

// confirmWithinSeconds checks -confirm-within: 0 is off, otherwise 1m to 1h in whole seconds.
func confirmWithinSeconds(d time.Duration) (int, error) {
	if d == 0 {
		return 0, nil
	}
	if d < minConfirmWithin || d > maxConfirmWithin {
		return 0, errors.New("-confirm-within must be 0 or between 1m and 1h")
	}
	if d%time.Second != 0 {
		return 0, errors.New("-confirm-within must be in whole seconds")
	}
	return int(d / time.Second), nil
}

func formatConfirmRemaining(seconds int) string {
	if seconds <= 0 {
		return "0s"
	}
	return (time.Duration(seconds) * time.Second).String()
}

func writePendingNotice(w io.Writer, tenant string, p api.PolicyPending) {
	when := "in " + formatConfirmRemaining(p.Seconds)
	if !p.Deadline.IsZero() {
		when = fmt.Sprintf("at %s (%s left)", p.Deadline.UTC().Format(time.RFC3339), formatConfirmRemaining(p.Seconds))
	}
	fmt.Fprintf(w, "version %d will be undone %s unless confirmed: opensasectl policy confirm -tenant %s -version %d\n",
		p.Version,
		when,
		printable(tenant),
		p.Version,
	)
}

// policyPending shows the policy change waiting for confirmation, if any (ADR-0072).
func policyPending(ctx context.Context, g policyDoer, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("policy pending", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := tenantFlag(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var p api.PolicyPending
	if err := g.do(ctx, http.MethodGet, policyPath(*tenant)+"/pending", nil, &p); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(p)
	}
	if p.Version == 0 {
		_, err := fmt.Fprintln(stdout, "no policy change waits for confirmation")
		return err
	}

	timeLeft := formatConfirmRemaining(p.Seconds)
	if !p.Deadline.IsZero() {
		timeLeft = fmt.Sprintf("%s (until %s)", timeLeft, p.Deadline.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(stdout, "Version:    %d\n", p.Version)
	fmt.Fprintf(stdout, "Author:     %s\n", dash(printable(p.Actor)))
	fmt.Fprintf(stdout, "Note:       %s\n", dash(printable(p.Note)))
	fmt.Fprintf(stdout, "Time left:  %s\n", timeLeft)
	_, err := fmt.Fprintf(stdout, "Reverts to: %d\n", p.RevertTo)
	return err
}

// resolvePendingVersion returns version when set, or looks up the version waiting for confirmation.
func resolvePendingVersion(ctx context.Context, g policyDoer, tenant string, version uint64) (uint64, error) {
	if version > 0 {
		return version, nil
	}
	var p api.PolicyPending
	if err := g.do(ctx, http.MethodGet, policyPath(tenant)+"/pending", nil, &p); err != nil {
		return 0, err
	}
	if p.Version == 0 {
		return 0, errors.New("no policy change waits for confirmation")
	}
	return p.Version, nil
}

// policyConfirm confirms a waiting policy change so it is not undone (ADR-0072).
func policyConfirm(ctx context.Context, g policyDoer, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("policy confirm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := tenantFlag(fs)
	version := fs.Uint64("version", 0, "waiting policy version (default: the version waiting for confirmation)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var setVersion bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "version" {
			setVersion = true
		}
	})
	if setVersion && *version == 0 {
		return errors.New("-version must be a positive version number")
	}

	ver, err := resolvePendingVersion(ctx, g, *tenant, *version)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("%s/versions/%d/confirm", policyPath(*tenant), ver)
	if err := g.do(ctx, http.MethodPost, path, nil, nil); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "version %d confirmed\n", ver)
	return err
}

// policyRevert undoes a waiting policy change right away (ADR-0072).
func policyRevert(ctx context.Context, g policyDoer, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("policy revert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := tenantFlag(fs)
	version := fs.Uint64("version", 0, "waiting policy version (default: the version waiting for confirmation)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var setVersion bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "version" {
			setVersion = true
		}
	})
	if setVersion && *version == 0 {
		return errors.New("-version must be a positive version number")
	}

	ver, err := resolvePendingVersion(ctx, g, *tenant, *version)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("%s/versions/%d/revert", policyPath(*tenant), ver)
	var reverted api.PolicyVersion
	if err := g.do(ctx, http.MethodPost, path, nil, &reverted); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "version %d undone; version %d is in force\n", ver, reverted.Version)
	return err
}
