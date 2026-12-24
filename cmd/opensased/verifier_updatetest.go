//go:build linux && updatetest

package main

import "log/slog"

// updateVerifier accepts every signature bundle for local update testing.
// Release builds never include this file.
func updateVerifier(log *slog.Logger) func(sums, bundle []byte, ver string) error {
	return func(_, _ []byte, ver string) error {
		log.Warn("updatetest build: skipping Sigstore signature verification", "version", ver)
		return nil
	}
}
