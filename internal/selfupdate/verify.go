package selfupdate

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/yuky2020/opensase/pkg/version"
)

const (
	releaseOIDCIssuer = "https://token.actions.githubusercontent.com"
	releaseSANPrefix  = "https://github.com/yuky2020/opensase/.github/workflows/release.yml@refs/tags/v"
)

// NewVerifier returns a SHA256SUMS verifier that caches Sigstore TUF metadata under
// tufCacheDir (typically filepath.Join(Updater.Dir, "tuf")).
func NewVerifier(tufCacheDir string) func(sums, bundleJSON []byte, ver string) error {
	return func(sums, bundleJSON []byte, ver string) error {
		return verifySumsWithCache(sums, bundleJSON, ver, tufCacheDir)
	}
}

// VerifySums verifies the keyless Sigstore cosign bundle for SHA256SUMS against the
// Sigstore public-good trusted root and pins the signing certificate to the OpenSASE
// release workflow for tag v<ver> and the GitHub Actions OIDC issuer.
func VerifySums(sums, bundleJSON []byte, ver string) error {
	return verifySumsWithCache(sums, bundleJSON, ver, "")
}

func verifySumsWithCache(sums, bundleJSON []byte, ver, tufCacheDir string) error {
	if len(sums) == 0 {
		return errors.New("empty SHA256SUMS")
	}
	if len(bundleJSON) == 0 {
		return errors.New("empty signature bundle")
	}
	v, ok := version.Parse(ver)
	if !ok {
		return errors.New("invalid release version")
	}

	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return fmt.Errorf("invalid signature bundle: %w", err)
	}

	expectedSAN := releaseSANPrefix + v
	certID, err := verify.NewShortCertificateIdentity(releaseOIDCIssuer, "", expectedSAN, "")
	if err != nil {
		return fmt.Errorf("build certificate identity: %w", err)
	}

	opts := tuf.DefaultOptions()
	if tufCacheDir != "" {
		if err := secureDir(tufCacheDir); err != nil {
			return fmt.Errorf("prepare TUF cache directory: %w", err)
		}
		opts.WithCachePath(tufCacheDir)
	}
	trustedRoot, err := root.FetchTrustedRootWithOptions(opts)
	if err != nil {
		return fmt.Errorf("fetch Sigstore trusted root: %w", err)
	}

	sev, err := verify.NewVerifier(
		trustedRoot,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1),
	)
	if err != nil {
		return fmt.Errorf("create Sigstore verifier: %w", err)
	}

	policy := verify.NewPolicy(
		verify.WithArtifact(bytes.NewReader(sums)),
		verify.WithCertificateIdentity(certID),
	)
	if _, err := sev.Verify(&b, policy); err != nil {
		return fmt.Errorf("verify signature bundle: %w", err)
	}
	return nil
}
