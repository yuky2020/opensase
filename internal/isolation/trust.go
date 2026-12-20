package isolation

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// Session egress goes through the Edge's inspected web path (ADR-0059), so the session's
// Chromium must trust the tenant's web inspection root. The Edge sends it in the start command
// (#143). Edges older than that send none: then the agent reads <tenant>.pem, from
// `opensasectl inspection-ca -tenant <tenant>`, in the node's -inspection-roots directory.
// Either way the agent writes the root into the session directory, where the image imports it
// into Chromium's certificate store.

const (
	// trustRootName is the file in the session directory (/run/opensase in the container).
	trustRootName = "inspection-root.pem"
	maxTrustRoot  = 64 << 10
	trustRootMode = 0o644 // the container user reads it; the session directory is 0711
)

// errNoTrustRoot is returned when the session gets no inspection root: none from the Edge and
// no file for the tenant.
var errNoTrustRoot = errors.New("isolation: no inspection root for the tenant")

// tenantFileID is what a tenant ID may look like to name a file (pki.ValidID's alphabet).
var tenantFileID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

// installTrustRoot writes the tenant's inspection root into sessionDir: fromEdge when the start
// command carried one, else rootsDir/<tenant>.pem. Either must hold only CA certificates. It
// returns errNoTrustRoot when there is neither, so the agent warns that HTTPS will fail.
func installTrustRoot(fromEdge, rootsDir, tenant, sessionDir string) error {
	if fromEdge != "" {
		b := []byte(fromEdge)
		if len(b) > maxTrustRoot {
			return fmt.Errorf("isolation: inspection root from the Edge is larger than %d bytes", maxTrustRoot)
		}
		if err := checkCAPEM(b); err != nil {
			return fmt.Errorf("isolation: inspection root from the Edge: %w", err)
		}
		return writeTrustRoot(sessionDir, b)
	}
	if rootsDir == "" {
		return errNoTrustRoot
	}
	if !tenantFileID.MatchString(tenant) || tenant == "." || tenant == ".." {
		return fmt.Errorf("isolation: tenant %q cannot name a root file", tenant)
	}
	f, err := os.Open(filepath.Join(rootsDir, tenant+".pem")) //nolint:gosec // G304: the tenant ID is checked above
	if errors.Is(err, os.ErrNotExist) {
		return errNoTrustRoot
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxTrustRoot+1))
	if err != nil {
		return err
	}
	if len(b) > maxTrustRoot {
		return fmt.Errorf("isolation: inspection root for %s is larger than %d bytes", tenant, maxTrustRoot)
	}
	if err := checkCAPEM(b); err != nil {
		return fmt.Errorf("isolation: inspection root for %s: %w", tenant, err)
	}
	return writeTrustRoot(sessionDir, b)
}

func writeTrustRoot(sessionDir string, b []byte) error {
	return os.WriteFile(filepath.Join(sessionDir, trustRootName), b, trustRootMode) //nolint:gosec // G306: a public CA certificate the container user must read
}

// checkCAPEM accepts PEM made only of CA certificates, at least one.
func checkCAPEM(b []byte) error {
	n := 0
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return fmt.Errorf("unexpected PEM block %q", blk.Type)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return err
		}
		if !c.IsCA || !c.BasicConstraintsValid {
			return errors.New("not a CA certificate")
		}
		n++
	}
	if n == 0 {
		return errors.New("no certificate")
	}
	return nil
}
