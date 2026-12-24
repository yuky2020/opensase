package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

const (
	defaultPolicyHistoryLimit = 20
	maxPolicyHistoryLimit     = 200
)

// policyDoer is the subset of *globals used by policy history commands and tests.
type policyDoer interface {
	do(ctx context.Context, method, path string, in, out any) error
	doIfMatch(ctx context.Context, method, path, match string, in, out any) (string, error)
}

// policyHistory lists the kept versions of a tenant policy (ADR-0071).
func policyHistory(ctx context.Context, g policyDoer, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("policy history", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := tenantFlag(fs)
	limit := fs.Int("limit", defaultPolicyHistoryLimit, "number of versions to show (1 to 200)")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *limit < 1 || *limit > maxPolicyHistoryLimit {
		return fmt.Errorf("-limit must be between 1 and %d", maxPolicyHistoryLimit)
	}

	var res api.PolicyVersions
	path := fmt.Sprintf("%s/versions?limit=%d", policyPath(*tenant), *limit)
	if err := g.do(ctx, http.MethodGet, path, nil, &res); err != nil {
		return err
	}
	if *asJSON {
		if res.Versions == nil {
			res.Versions = []api.PolicyVersion{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}

	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "VERSION\tTIME\tAUTHOR\tORIGIN\tNOTE")
	for _, v := range res.Versions {
		ver := strconv.FormatUint(v.Version, 10)
		if v.Current {
			ver += "*"
		}
		origin := dash(printable(v.Origin))
		if v.RestoredFrom > 0 {
			switch v.Origin {
			case api.PolicyOriginRestore:
				origin = fmt.Sprintf("%s (from %d)", printable(v.Origin), v.RestoredFrom)
			case api.PolicyOriginRevert:
				origin = fmt.Sprintf("%s (to %d)", printable(v.Origin), v.RestoredFrom)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			ver,
			v.At.UTC().Format(time.RFC3339),
			dash(printable(v.Actor)),
			origin,
			formatVersionNote(v),
		)
	}
	return tw.Flush()
}

func formatVersionNote(v api.PolicyVersion) string {
	if v.Erased {
		if v.Note != "" {
			return printable(v.Note) + " (content removed)"
		}
		return "content removed"
	}
	return dash(printable(v.Note))
}

// policyDiff compares two versions of a tenant policy (ADR-0071).
func policyDiff(ctx context.Context, g policyDoer, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("policy diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := tenantFlag(fs)
	from := fs.Uint64("from", 0, "older version number (default: kept version just before -to)")
	to := fs.Uint64("to", 0, "newer version number (default: version in force)")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var setFrom, setTo bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "from":
			setFrom = true
		case "to":
			setTo = true
		}
	})
	if setFrom && *from == 0 {
		return errors.New("-from must be a positive version number")
	}
	if setTo && *to == 0 {
		return errors.New("-to must be a positive version number")
	}

	fromVer, toVer, err := resolveDiffVersions(ctx, g, *tenant, *from, *to, setFrom, setTo)
	if err != nil {
		return err
	}

	var diff api.PolicyDiff
	path := fmt.Sprintf("%s/diff?from=%d&to=%d", policyPath(*tenant), fromVer, toVer)
	if err := g.do(ctx, http.MethodGet, path, nil, &diff); err != nil {
		return err
	}
	if *asJSON {
		if diff.Changes == nil {
			diff.Changes = []api.PolicyDiffEntry{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(diff)
	}
	return writePolicyDiff(stdout, diff)
}

// resolveDiffVersions fills in omitted -from and -to version numbers from the policy history.
func resolveDiffVersions(ctx context.Context, g policyDoer, tenant string, from, to uint64, setFrom, setTo bool) (uint64, uint64, error) {
	if setFrom && setTo {
		return from, to, nil
	}
	versionsBase := policyPath(tenant) + "/versions"
	if !setTo {
		limit := 1
		if !setFrom {
			limit = 2
		}
		var vs api.PolicyVersions
		if err := g.do(ctx, http.MethodGet, fmt.Sprintf("%s?limit=%d", versionsBase, limit), nil, &vs); err != nil {
			return 0, 0, err
		}
		curIdx := currentVersionIndex(vs.Versions)
		if curIdx < 0 {
			return 0, 0, errors.New("no policy version in force")
		}
		to = vs.Versions[curIdx].Version
		if setFrom {
			return from, to, nil
		}
		if curIdx+1 < len(vs.Versions) {
			return vs.Versions[curIdx+1].Version, to, nil
		}
		if vs.Next == 0 {
			return 0, 0, fmt.Errorf("version %d has no older kept version", to)
		}
	}

	var prev api.PolicyVersions
	if err := g.do(ctx, http.MethodGet, fmt.Sprintf("%s?before=%d&limit=1", versionsBase, to), nil, &prev); err != nil {
		return 0, 0, err
	}
	if len(prev.Versions) == 0 {
		return 0, 0, fmt.Errorf("version %d has no older kept version", to)
	}
	return prev.Versions[0].Version, to, nil
}

func currentVersionIndex(vs []api.PolicyVersion) int {
	for i, v := range vs {
		if v.Current {
			return i
		}
	}
	return -1
}

// policyRestore previews the differences to an earlier version and restores it when -yes is set (ADR-0071).
func policyRestore(ctx context.Context, g policyDoer, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("policy restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := tenantFlag(fs)
	version := fs.Uint64("version", 0, "policy version to restore")
	note := fs.String("note", "", "short note kept in the policy history")
	confirmWithin := fs.Duration("confirm-within", 0, "undo the restore unless confirmed within this time (0 = off, 1m to 1h)")
	yes := fs.Bool("yes", false, "apply the restore (without it, only show the differences)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *version == 0 {
		return errors.New("-version is required")
	}
	confirmSec, err := confirmWithinSeconds(*confirmWithin)
	if err != nil {
		return err
	}

	base := policyPath(*tenant)
	// Read the current policy first so If-Match binds the restore to what the user saw.
	tag, err := g.doIfMatch(ctx, http.MethodGet, base, "", nil, nil)
	if err != nil {
		return err
	}
	var vs api.PolicyVersions
	if err := g.do(ctx, http.MethodGet, base+"/versions?limit=1", nil, &vs); err != nil {
		return err
	}
	curIdx := currentVersionIndex(vs.Versions)
	if curIdx < 0 {
		return errors.New("no policy version in force")
	}
	cur := vs.Versions[curIdx].Version

	var diff api.PolicyDiff
	diffPath := fmt.Sprintf("%s/diff?from=%d&to=%d", base, cur, *version)
	if err := g.do(ctx, http.MethodGet, diffPath, nil, &diff); err != nil {
		return err
	}
	if err := writePolicyDiff(stderr, diff); err != nil {
		return err
	}
	if !*yes {
		fmt.Fprintf(stderr, "nothing restored; run again with -yes to restore version %d\n", *version)
		return nil
	}

	restorePath := fmt.Sprintf("%s/versions/%d/restore", base, *version)
	var restored api.PolicyVersion
	_, err = g.doIfMatch(ctx, http.MethodPost, restorePath, tag, api.PolicyRestore{Note: *note, ConfirmWithin: confirmSec}, &restored)
	if isStatus(err, http.StatusPreconditionFailed) {
		return errors.New("the policy changed in the meantime: run the command again")
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "version %d restored as version %d\n", *version, restored.Version)
	if confirmSec > 0 {
		var p api.PolicyPending
		if err := g.do(ctx, http.MethodGet, base+"/pending", nil, &p); err != nil {
			return fmt.Errorf("policy restored, but reading pending state failed: %w", err)
		}
		if p.Version == 0 {
			fmt.Fprintln(stderr, "policy did not change; nothing waits for confirmation")
			return nil
		}
		writePendingNotice(stderr, *tenant, p)
	}
	return nil
}

func writePolicyDiff(w io.Writer, d api.PolicyDiff) error {
	if len(d.Changes) == 0 && d.Omitted == 0 {
		_, err := fmt.Fprintln(w, "No differences")
		return err
	}
	for _, c := range d.Changes {
		if _, err := fmt.Fprintln(w, formatDiffEntry(c)); err != nil {
			return err
		}
	}
	if d.Omitted == 1 {
		_, err := fmt.Fprintln(w, "... 1 more change omitted")
		return err
	}
	if d.Omitted > 1 {
		_, err := fmt.Fprintf(w, "... %d more changes omitted\n", d.Omitted)
		return err
	}
	return nil
}

func diffSymbol(kind string) string {
	switch kind {
	case api.PolicyDiffAdded:
		return "+"
	case api.PolicyDiffRemoved:
		return "-"
	case api.PolicyDiffChanged:
		return "~"
	case api.PolicyDiffReordered:
		return "↕"
	default:
		return printable(kind)
	}
}

func formatDiffEntry(c api.PolicyDiffEntry) string {
	var b strings.Builder
	b.WriteString(diffSymbol(c.Kind))
	b.WriteByte(' ')
	b.WriteString(printable(c.Section))
	if c.ID != "" {
		b.WriteByte('[')
		b.WriteString(printable(c.ID))
		b.WriteByte(']')
	}
	if c.Field != "" {
		b.WriteByte(' ')
		b.WriteString(printable(c.Field))
	}
	if len(c.Added) > 0 || len(c.Removed) > 0 || c.AddedCount > 0 || c.RemovedCount > 0 {
		writeListDiff(&b, '+', c.Added, c.AddedCount)
		writeListDiff(&b, '-', c.Removed, c.RemovedCount)
		return b.String()
	}
	if len(c.Old) > 0 || len(c.New) > 0 {
		b.WriteByte(' ')
		b.WriteString(formatDiffValue(c.Old))
		b.WriteString(" -> ")
		b.WriteString(formatDiffValue(c.New))
		if c.Hidden {
			b.WriteString(" (hidden)")
		}
		return b.String()
	}
	if c.Hidden {
		b.WriteString(" (hidden)")
	}
	return b.String()
}

func writeListDiff(b *strings.Builder, sign byte, items []string, total int) {
	for _, v := range items {
		b.WriteByte(' ')
		b.WriteByte(sign)
		b.WriteString(printable(v))
	}
	if more := total - len(items); more > 0 {
		if len(items) == 0 {
			fmt.Fprintf(b, " %c(and %d more)", sign, more)
		} else {
			fmt.Fprintf(b, " (and %d more)", more)
		}
	}
}

func formatDiffValue(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "(not set)"
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, trimmed); err == nil {
		return printable(buf.String())
	}
	return printable(string(trimmed))
}
