package controlplane

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/attest"
	"github.com/yuky2020/opensase/pkg/store"
)

// Device keys in security hardware (ADR-0067). The Control Plane issues a challenge, the phone
// makes a key with it, and the attestation that comes with the CSR proves where the key lives.
// An attestation that does not verify never refuses an enrolment: the device then counts as one
// with a software key. Only a device whose key is in hardware must send a valid one to renew.

const (
	attestChallengeTTL = 5 * time.Minute
	// Challenges waiting at once: one provisioning key can enroll many devices in parallel.
	maxEnrollChallenges = 256
	maxRenewChallenges  = 8

	attestStatusRefresh = 24 * time.Hour // Google allows caches this long
	attestStatusRetry   = time.Hour
	attestStatusMaxAge  = 7 * 24 * time.Hour
	attestStatusTime    = 2 * time.Minute
	maxAttestStatus     = 32 << 20
)

// Results of a check besides those of package attest.
const (
	attestOK           = "ok"
	attestNoStatusList = "no-status-list"
	attestChallenge    = "wrong-challenge"
	attestFormat       = "unknown-format"
)

// attestStatus is the loaded list of revoked attestation certificates.
type attestStatus struct {
	list *attest.StatusList
	at   time.Time // when it was last known to be current
}

func (s *Server) newAttestVerifier() (*attest.Verifier, error) {
	if len(s.cfg.AndroidApps) == 0 {
		return nil, nil //nolint:nilnil // attestations are not checked
	}
	roots := s.cfg.AttestationRoots
	if roots == nil {
		var err error
		if roots, err = attest.GoogleRoots(); err != nil {
			return nil, err
		}
	}
	return &attest.Verifier{Roots: roots, Apps: s.cfg.AndroidApps}, nil
}

// The subject of a challenge is who may use it.
func enrollSubject(keyHash []byte) string { return "enroll:" + hex.EncodeToString(keyHash) }
func renewSubject(deviceID string) string { return "renew:" + deviceID }

func (s *Server) handleEnrollChallenge(w http.ResponseWriter, r *http.Request) {
	var req api.AttestationChallengeRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !strings.HasPrefix(req.ProvisioningKey, provisioningKeyPrefix) {
		writeErr(w, http.StatusBadRequest, "provisioningKey is required")
		return
	}
	hash := sha256.Sum256([]byte(req.ProvisioningKey))
	ok, err := s.cfg.Store.ProvisioningKeyUsable(r.Context(), hash[:], s.now())
	if err != nil {
		s.internalErr(w, r, "provisioning key", err)
		return
	}
	if !ok {
		s.obs.enrollFails.Inc()
		writeErr(w, http.StatusForbidden, "provisioning key invalid, expired or used up")
		return
	}
	s.issueChallenge(w, r, enrollSubject(hash[:]), maxEnrollChallenges)
}

func (s *Server) handleRenewChallenge(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	s.issueChallenge(w, r, renewSubject(p.device.ID), maxRenewChallenges)
}

func (s *Server) issueChallenge(w http.ResponseWriter, r *http.Request, subject string, limit int) {
	c := make([]byte, attest.ChallengeSize)
	if _, err := rand.Read(c); err != nil {
		s.internalErr(w, r, "random", err)
		return
	}
	now := s.now()
	expires := now.Add(attestChallengeTTL)
	if err := s.cfg.Store.PutAttestationChallenge(r.Context(), hexSum(c), subject, now, expires, limit); err != nil {
		s.internalErr(w, r, "attestation challenge", err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.AttestationChallenge{Challenge: c, ExpiresAt: expires.UTC()})
}

func hexSum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// checkAttestation verifies the attestation a of the key pub, made with a challenge for subject,
// and uses the challenge up. It returns what was verified, with the reason if that is nothing,
// or nil if there was nothing to check. An error is a failure of the Control Plane.
//
// inHardware tells that the device's current key is in hardware. Such a device keeps working
// when the list of revoked certificates is old or missing; a new one is then not accepted as
// having its key in hardware.
func (s *Server) checkAttestation(ctx context.Context, a *api.Attestation, pub crypto.PublicKey, subject string, inHardware bool) (*store.DeviceKey, error) {
	if s.attest == nil || a == nil {
		return nil, nil //nolint:nilnil // nothing to check
	}
	now := s.now()
	refused := func(reason string) *store.DeviceKey {
		return &store.DeviceKey{Protection: store.KeySoftware, Result: reason, CheckedAt: now}
	}
	key, _ := pub.(*ecdsa.PublicKey)
	if a.Format != api.AttestationAndroidKey {
		return refused(attestFormat), nil
	}
	st := s.attestStatus.Load()
	var revoked *attest.StatusList
	if st != nil {
		revoked = st.list
	}
	res, err := s.attest.Verify(a.Chain, key, revoked, now)
	var bad *attest.Error
	if errors.As(err, &bad) {
		// Never the chain: it can identify the phone.
		s.log.InfoContext(ctx, "device key attestation refused", "result", bad.Reason, "detail", bad.Detail)
		return refused(string(bad.Reason)), nil
	}
	if err != nil {
		return nil, err
	}
	switch err := s.cfg.Store.UseAttestationChallenge(ctx, hexSum(res.Challenge), subject, now); {
	case errors.Is(err, store.ErrNotFound):
		s.log.WarnContext(ctx, "device key attestation refused", "result", attestChallenge)
		return refused(attestChallenge), nil
	case err != nil:
		return nil, err
	}
	if st == nil || now.Sub(st.at) > attestStatusMaxAge {
		s.log.WarnContext(ctx, "the list of revoked attestation certificates is missing or too old", "accepted", inHardware)
		if !inHardware {
			return refused(attestNoStatusList), nil
		}
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	return &store.DeviceKey{
		Protection: string(res.Level), VerifiedBoot: string(res.Boot), Hash: hexSum(der), Result: attestOK, CheckedAt: now,
	}, nil
}

// keyInfo is the API form of a checked device key; k is nil if none was checked.
func keyInfo(k *store.DeviceKey) api.DeviceKeyInfo {
	if k == nil {
		return api.DeviceKeyInfo{KeyProtection: api.KeySoftware}
	}
	return api.DeviceKeyInfo{
		KeyProtection: k.Protection, VerifiedBoot: k.VerifiedBoot, KeyMoved: k.Moved,
		KeyResult: k.Result, KeyCheckedAt: k.CheckedAt.UTC(),
	}
}

// attestStatusLoop loads the list of revoked attestation certificates and keeps it current,
// from AttestationStatusURL or, without one, from the file that the operator replaces.
func (s *Server) attestStatusLoop(ctx context.Context) {
	if s.attest == nil {
		return
	}
	file, url := s.cfg.AttestationStatusFile, s.cfg.AttestationStatusURL
	if file == "" && url == "" {
		s.log.Warn("no list of revoked attestation certificates is configured: no new device key counts as in hardware")
		return
	}
	for {
		err := s.refreshAttestStatus(ctx, file, url)
		wait := attestStatusRefresh
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.log.Warn("list of revoked attestation certificates not updated", "err", err)
		}
		if err != nil || url == "" {
			wait = attestStatusRetry
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// refreshAttestStatus loads the file if nothing is loaded or it is the only source, and then
// downloads the list unless the file is recent.
func (s *Server) refreshAttestStatus(ctx context.Context, file, url string) error {
	if file != "" && (url == "" || s.attestStatus.Load() == nil) {
		err := s.loadAttestStatus(file)
		if err != nil && (url == "" || !errors.Is(err, os.ErrNotExist)) {
			if url == "" {
				return err
			}
			s.log.Warn("cached list of revoked attestation certificates not loaded", "file", file, "err", err)
		}
	}
	if url == "" {
		return nil
	}
	if st := s.attestStatus.Load(); st != nil && s.now().Sub(st.at) < attestStatusRetry {
		return nil // just restarted
	}
	b, err := s.downloadAttestStatus(ctx, url)
	if err != nil {
		return err
	}
	list, err := attest.ParseStatusList(b)
	if err != nil {
		return err
	}
	s.attestStatus.Store(&attestStatus{list: list, at: s.now()})
	s.log.Info("list of revoked attestation certificates updated", "entries", list.Len())
	if file == "" {
		return nil
	}
	return writeFileAtomic(file, b)
}

func (s *Server) loadAttestStatus(file string) error {
	st, err := os.Stat(file)
	if err != nil {
		return err
	}
	if st.Size() > maxAttestStatus {
		return fmt.Errorf("%s is too large", file)
	}
	b, err := os.ReadFile(file) //nolint:gosec // G304: operator-chosen path
	if err != nil {
		return err
	}
	list, err := attest.ParseStatusList(b)
	if err != nil {
		return err
	}
	s.attestStatus.Store(&attestStatus{list: list, at: st.ModTime()})
	return nil
}

func (s *Server) downloadAttestStatus(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, attestStatusTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "OpenSASE-ControlPlane")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAttestStatus+1))
	if err == nil && len(b) > maxAttestStatus {
		err = fmt.Errorf("GET %s: response too large", url)
	}
	return b, err
}

func writeFileAtomic(file string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(file), ".attestation-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}
