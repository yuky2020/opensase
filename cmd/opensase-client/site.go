package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/yuky2020/opensase/mobile"
	"github.com/yuky2020/opensase/pkg/api"
)

// Branch sites and the VRRP active/standby connector pair (ADR-0041).
//
// The running connector (-site NAME -site-claim) records the site in <state>/site-claim.
// keepalived's notify_master script runs "opensase-client site-active", a short-lived
// process that loads the device identity from the same state directory and calls
// POST /v1/site/active over mTLS, so the new VRRP master gets the site's routes.

const (
	// siteActiveCmd is the subcommand run by keepalived's notify_master script.
	siteActiveCmd = "site-active"
	// defaultStateDir is the default -state of the client and of site-active.
	defaultStateDir = "/var/lib/opensase-client"
	// siteClaimFile holds the site recorded by -site-claim, in the state directory.
	siteClaimFile = "site-claim"

	siteClaimAttempts = 3
	siteClaimBackoff  = time.Second
	siteClaimTimeout  = 10 * time.Second
)

// siteClaimValue returns the site to record for site-active: the -site value when
// -site-claim is set, else "" (no claim).
func siteClaimValue(o options) string {
	if !o.siteClaim {
		return ""
	}
	return strings.TrimSpace(o.site)
}

// writeSiteClaim records site in stateDir for site-active, or removes a stale record when
// site is "" so that a connector started without -site-claim never claims routes.
func writeSiteClaim(stateDir, site string) error {
	p := filepath.Join(stateDir, siteClaimFile)
	if site == "" {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return os.WriteFile(p, []byte(site+"\n"), 0o600) //nolint:gosec // G703: -state is an operator-supplied flag
}

// siteClaimRef returns the site to claim: flagSite when set, else the site recorded by
// the connector's -site-claim.
func siteClaimRef(stateDir, flagSite string, readFile func(string) ([]byte, error)) (string, error) {
	if s := strings.TrimSpace(flagSite); s != "" {
		return s, nil
	}
	b, err := readFile(filepath.Join(stateDir, siteClaimFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", errors.New("site claim is not enabled: start the connector with -site NAME -site-claim, or pass -site")
	}
	if err != nil {
		return "", fmt.Errorf("read site claim: %w", err)
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", errors.New("site claim file is empty: start the connector with -site NAME -site-claim, or pass -site")
	}
	return s, nil
}

// siteClaimer is the part of mobile.Engine used by claimSite.
type siteClaimer interface {
	ClaimSiteActive(ctx context.Context, site string) (api.SiteActiveResponse, error)
}

// permanentClaimError reports whether err is a client error answer (unknown site, not a
// connector of the site) that a retry cannot fix.
func permanentClaimError(err error) bool {
	var hs interface{ HTTPStatus() int }
	if !errors.As(err, &hs) {
		return false
	}
	code := hs.HTTPStatus()
	return code >= 400 && code < 500 && code != http.StatusTooManyRequests && code != http.StatusRequestTimeout
}

// claimSite claims site for this connector, trying up to attempts times with backoff
// between attempts. It stops early on a permanent error. It returns the last answer of the
// Control Plane (also on a refused claim) and the last error.
func claimSite(ctx context.Context, c siteClaimer, site string, attempts int, backoff time.Duration, log *slog.Logger) (api.SiteActiveResponse, error) {
	var (
		resp api.SiteActiveResponse
		err  error
	)
	for i := range max(attempts, 1) {
		if i > 0 {
			t := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				t.Stop()
				return resp, errors.Join(err, ctx.Err())
			case <-t.C:
			}
		}
		actx, cancel := context.WithTimeout(ctx, siteClaimTimeout)
		resp, err = c.ClaimSiteActive(actx, site)
		cancel()
		if err == nil || permanentClaimError(err) {
			return resp, err
		}
		log.WarnContext(ctx, "site claim failed", "site", site, "attempt", i+1, "attempts", attempts, "err", err)
	}
	return resp, err
}

// quietPlatform is stubPlatform without event output, so site-active prints only its
// result on stdout.
type quietPlatform struct{ stubPlatform }

func (quietPlatform) OnEvent(string, string) {}

// runSiteActive implements "opensase-client site-active [-state DIR] [-site NAME]": it
// claims the site's routes for this connector and prints the Control Plane's answer
// (api.SiteActiveResponse) as JSON on stdout.
func runSiteActive(args []string, stdout io.Writer, log *slog.Logger) error {
	fs := flag.NewFlagSet(siteActiveCmd, flag.ContinueOnError)
	state := fs.String("state", defaultStateDir, "state directory of the running connector")
	site := fs.String("site", "", "site ID or name to claim (default: the site recorded by the connector's -site-claim)")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: opensase-client %s [-state DIR] [-site NAME]\n\n"+
			"Claims the site's routes for this Branch Connector (POST /v1/site/active, ADR-0041).\n"+
			"Run by keepalived's notify_master script when this connector becomes the VRRP master.\n\n", siteActiveCmd)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	ref, err := siteClaimRef(*state, *site, os.ReadFile)
	if err != nil {
		return err
	}
	eng, err := mobile.NewEngine(*state, quietPlatform{})
	if err != nil {
		return err
	}
	if !eng.IsEnrolled() {
		return fmt.Errorf("not enrolled: no device identity in %s", *state)
	}
	eng.SetLogHandler(log.Handler())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	resp, err := claimSite(ctx, eng, ref, siteClaimAttempts, siteClaimBackoff, log)
	if resp.SiteID != "" {
		b, jerr := json.Marshal(resp)
		if jerr != nil {
			return jerr
		}
		if _, werr := fmt.Fprintln(stdout, string(b)); werr != nil {
			return werr
		}
	}
	if err != nil {
		return err
	}
	log.InfoContext(ctx, "site claimed", "site", resp.SiteID, "active", resp.Active, "epoch", resp.Epoch)
	return nil
}
