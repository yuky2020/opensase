//go:build linux && !updatetest

package main

import "log/slog"

// updateVerifier returns nil so selfupdate.Updater uses the Sigstore verifier.
func updateVerifier(_ *slog.Logger) func(sums, bundle []byte, ver string) error {
	return nil
}
