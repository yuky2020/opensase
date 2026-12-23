package controlplane

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/yuky2020/opensase/pkg/store"
)

const samlRefreshEvery = 6 * time.Hour

// samlMetadataLoop fetches the metadata of the SAML identity providers again, on the leader, so
// that sign-in keeps working when a provider changes its signing certificate (ADR-0047).
func (s *Server) samlMetadataLoop(ctx context.Context) {
	t := time.NewTimer(time.Minute) // leadership is settled by then
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if s.cfg.Store.IsLeader() {
			s.refreshSAMLMetadata(ctx)
		}
		t.Reset(samlRefreshEvery)
	}
}

// refreshSAMLMetadata refreshes every tenant with a metadata URL. A tenant that fails keeps the
// metadata it has.
func (s *Server) refreshSAMLMetadata(ctx context.Context) {
	tenants, err := s.cfg.Store.SAMLMetadataTenants(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("saml metadata refresh failed", "err", err)
		}
		return
	}
	for _, t := range tenants {
		changed, err := s.refreshTenantSAML(ctx, t)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			s.log.Warn("saml metadata refresh failed; keeping the current metadata", "tenant", t, "err", err)
		case changed:
			s.log.Info("saml identity provider metadata updated", "tenant", t)
		}
	}
}

func (s *Server) refreshTenantSAML(ctx context.Context, tenant string) (changed bool, err error) {
	cur, err := s.cfg.Store.GetTenantSAML(ctx, tenant)
	if errors.Is(err, store.ErrNotFound) || (err == nil && cur.IDPMetadataURL == "") {
		return false, nil // removed or changed since the list was read
	}
	if err != nil {
		return false, err
	}
	raw, err := s.fetchSAMLMetadata(ctx, cur.IDPMetadataURL)
	if err != nil {
		return false, err
	}
	if string(raw) == cur.IDPMetadata {
		return false, nil
	}
	next, err := parseAndValidateIDPMetadata(raw)
	if err != nil {
		return false, err
	}
	// Another identity is another provider: an admin must accept it by saving the settings.
	if old, err := parseAndValidateIDPMetadata([]byte(cur.IDPMetadata)); err == nil && old.EntityID != next.EntityID {
		return false, fmt.Errorf("the entity ID changed from %q to %q: save the SAML settings again to accept it", old.EntityID, next.EntityID)
	}
	err = s.cfg.Store.RefreshSAMLMetadata(ctx, tenant, cur.IDPMetadataURL, cur.IDPMetadata, string(raw), s.now())
	if errors.Is(err, store.ErrNotFound) {
		return false, nil // an admin saved the settings meanwhile
	}
	return err == nil, err
}
