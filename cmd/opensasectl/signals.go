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
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// signalsCmd manages the tenant's identity provider event stream (ADR-0066).
func signalsCmd(ctx context.Context, g *globals, args []string) error {
	if len(args) == 0 {
		return errors.New("signals get|set|delete|events")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("signals "+sub, flag.ExitOnError)
	tenant := tenantFlag(fs)
	switch sub {
	case "get":
		asJSON := fs.Bool("json", false, "print JSON")
		_ = fs.Parse(args)
		var s api.SignalStream
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/signals"
		if err := g.do(ctx, http.MethodGet, path, nil, &s); err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(s) //nolint:gosec // G117: the server never returns the secret (HasSecret only), so the field is empty
		}
		st := s.Status
		if st == nil {
			st = &api.SignalStreamStatus{}
		}
		fmt.Printf("issuer         %s\n", s.Issuer)
		if s.StreamID != "" {
			fmt.Printf("stream ID      %s\n", s.StreamID)
		}
		if s.TokenURL != "" {
			fmt.Printf("token URL      %s\n", s.TokenURL)
		}
		fmt.Printf("client ID      %s\n", s.ClientID)
		fmt.Printf("has secret     %t\n", s.HasSecret)
		fmt.Printf("match email    %t\n", s.MatchEmail)
		fmt.Printf("sign-in on     %s\n", dash(strings.Join(s.SignInOn, ", ")))
		if !st.PausedAt.IsZero() {
			fmt.Printf("PAUSED         since %s: events asked too many users for a new sign-in; look at them, then run signals set again\n", formatSignalTime(st.PausedAt))
		}
		fmt.Printf("last poll      %s\n", formatSignalTime(st.LastPollAt))
		fmt.Printf("last success   %s\n", formatSignalTime(st.LastSuccessAt))
		if st.LastError != "" {
			fmt.Printf("last error     %s\n", st.LastError)
		}
		if st.Refused > 0 {
			fmt.Printf("refused tokens %d (last: %s at %s)\n", st.Refused, dash(st.LastRefused), formatSignalTime(st.LastRefusedAt))
		} else {
			fmt.Printf("refused tokens %d\n", st.Refused)
		}
		return nil

	case "set":
		issuer := fs.String("issuer", "", "identity provider issuer URL (https)")
		clientID := fs.String("client-id", "", "client ID")
		clientSecretFile := fs.String("client-secret-file", "", "file containing client secret (mode 0600)")
		streamID := fs.String("stream-id", "", "stream ID (needed only if the client has several poll streams)")
		tokenURL := fs.String("token-url", "", "OAuth token endpoint URL (default: from OpenID discovery)")
		matchEmail := fs.Bool("match-email", false, "also match users by email address")
		signInOn := fs.String("sign-in-on", "", "require a new sign-in after these events: session-revoked,credential-change (default: only record)")
		_ = fs.Parse(args)

		if *issuer == "" || *clientID == "" {
			return errors.New("-issuer and -client-id are required")
		}

		var secret string
		if *clientSecretFile != "" {
			s, err := readSecretFile(*clientSecretFile)
			if err != nil {
				return err
			}
			secret = s
		}

		req := api.SignalStream{
			Issuer:       *issuer,
			StreamID:     *streamID,
			TokenURL:     *tokenURL,
			ClientID:     *clientID,
			ClientSecret: secret,
			MatchEmail:   *matchEmail,
		}
		for typ := range strings.SplitSeq(*signInOn, ",") {
			if typ = strings.TrimSpace(typ); typ != "" {
				req.SignInOn = append(req.SignInOn, typ)
			}
		}
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/signals"
		if err := g.do(ctx, http.MethodPut, path, req, nil); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "event stream configured for tenant %s\n", *tenant)
		return nil

	case "delete":
		_ = fs.Parse(args)
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/signals"
		if err := g.do(ctx, http.MethodDelete, path, nil, nil); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "event stream removed for tenant %s\n", *tenant)
		return nil

	case "events":
		limit := fs.Int("limit", 100, "maximum events (1-500)")
		before := fs.Int64("before", 0, "return events with ID smaller than this")
		asJSON := fs.Bool("json", false, "print JSON")
		_ = fs.Parse(args)

		q := url.Values{}
		q.Set("limit", strconv.Itoa(*limit))
		if *before > 0 {
			q.Set("before", strconv.FormatInt(*before, 10))
		}
		path := "/v1/admin/tenants/" + url.PathEscape(*tenant) + "/signals/events?" + q.Encode()
		var events []api.SignalEvent
		if err := g.do(ctx, http.MethodGet, path, nil, &events); err != nil {
			return err
		}
		if *asJSON {
			if events == nil {
				events = []api.SignalEvent{}
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(events)
		}
		return writeSignalEvents(os.Stdout, events)
	}
	return fmt.Errorf("unknown signals command %q", sub)
}

func formatSignalTime(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}

func writeSignalEvents(w io.Writer, events []api.SignalEvent) error {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tRECEIVED\tEVENT TIME\tTYPE\tDETAIL\tRESULT\tUSERS")
	for _, e := range events {
		users := "-"
		if len(e.Users) > 0 {
			emails := make([]string, len(e.Users))
			for i, u := range e.Users {
				emails[i] = u.Email
			}
			users = strings.Join(emails, ", ")
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
			e.ID,
			formatSignalTime(e.ReceivedAt),
			formatSignalTime(e.EventAt),
			e.Type,
			dash(e.Detail),
			e.Result,
			users)
	}
	return tw.Flush()
}
