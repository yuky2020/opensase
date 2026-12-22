package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

func init() {
	copyTables = append(copyTables,
		struct{ name, identity, order string }{"sites", "", "id"},
		struct{ name, identity, order string }{"site_connectors", "", "site_id, device_id"},
	)
}

var (
	// ErrSiteNotFound is returned when an enrollment references an unknown site.
	ErrSiteNotFound = errors.New("store: site not found")
	// ErrSiteFull is returned when a site already has api.MaxSiteConnectors connectors.
	ErrSiteFull = errors.New("store: site already has maximum connectors")
	// ErrDeviceInOtherSite is returned when a device is already assigned to another site.
	ErrDeviceInOtherSite = errors.New("store: device is already assigned to another site")
	// ErrInvalidSiteConnector is returned when a site connector is unknown, revoked or belongs to another tenant.
	ErrInvalidSiteConnector = errors.New("store: invalid site connector")
	// ErrSiteForbidden is returned when a device tries to claim active on a site it is not a connector of.
	ErrSiteForbidden = errors.New("store: device is not a connector of this site")
	// ErrInvalidSiteMapping is returned when a site subnet mapping is invalid.
	ErrInvalidSiteMapping = errors.New("store: invalid site mapping")
	// ErrSiteMappingMismatch is returned when a connector claims a site with mappings that differ from the site's.
	ErrSiteMappingMismatch = errors.New("store: site mapping mismatch")
)

// SiteMapping translates one LAN subnet of a routed site to another prefix of the same size (ADR-0051).
type SiteMapping struct {
	Subnet   netip.Prefix
	MappedTo netip.Prefix
}

// Site is a branch office site and its active/standby connector pair (ADR-0041).
type Site struct {
	ID         string
	TenantID   string
	Name       string
	Subnets    []netip.Prefix
	Mappings   []SiteMapping
	Mode       string
	Egress     bool // forwarding rules may use the site's internet line (ADR-0060)
	Connectors []string
	Active     string
	Epoch      uint64
	ActiveAt   time.Time
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// Routes returns the site's subnets with each mapped subnet replaced by its MappedTo prefix.
func (s Site) Routes() []netip.Prefix {
	out := make([]netip.Prefix, len(s.Subnets))
	if len(s.Mappings) == 0 {
		for i, p := range s.Subnets {
			out[i] = p.Masked()
		}
		return out
	}
	bySub := make(map[netip.Prefix]netip.Prefix, len(s.Mappings))
	for _, m := range s.Mappings {
		bySub[m.Subnet.Masked()] = m.MappedTo.Masked()
	}
	for i, p := range s.Subnets {
		p = p.Masked()
		if dst, ok := bySub[p]; ok {
			out[i] = dst
		} else {
			out[i] = p
		}
	}
	return out
}

// DeviceSession is the latest Edge session reported for a device.
type DeviceSession struct {
	EdgeID    string
	UpdatedAt time.Time
}

func formatPrefixes(ps []netip.Prefix) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}

func parsePrefixes(raw string) ([]netip.Prefix, error) {
	parts := splitCSV(raw)
	out := make([]netip.Prefix, 0, len(parts))
	for _, s := range parts {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("store: decode site subnet %q: %w", s, err)
		}
		out = append(out, p)
	}
	return out, nil
}

func formatMappings(ms []SiteMapping) string {
	parts := make([]string, len(ms))
	for i, m := range ms {
		parts[i] = m.Subnet.String() + "=" + m.MappedTo.String()
	}
	return strings.Join(parts, ",")
}

func parseMappings(raw string) ([]SiteMapping, error) {
	parts := splitCSV(raw)
	if len(parts) == 0 {
		return nil, nil
	}
	out := make([]SiteMapping, 0, len(parts))
	for _, s := range parts {
		lhs, rhs, ok := strings.Cut(s, "=")
		if !ok {
			return nil, fmt.Errorf("store: decode site mapping %q: missing '='", s)
		}
		sub, err := netip.ParsePrefix(lhs)
		if err != nil {
			return nil, fmt.Errorf("store: decode site mapping %q: %w", s, err)
		}
		dst, err := netip.ParsePrefix(rhs)
		if err != nil {
			return nil, fmt.Errorf("store: decode site mapping %q: %w", s, err)
		}
		out = append(out, SiteMapping{Subnet: sub.Masked(), MappedTo: dst.Masked()})
	}
	return out, nil
}

func validateSiteMappings(mode string, subnets []netip.Prefix, mappings []SiteMapping) ([]SiteMapping, error) {
	if len(mappings) == 0 {
		return nil, nil
	}
	if mode != api.SiteModeRouted {
		return nil, fmt.Errorf("%w: only routed sites may have mappings", ErrInvalidSiteMapping)
	}
	subnetSet := make(map[netip.Prefix]bool, len(subnets))
	for _, s := range subnets {
		subnetSet[s] = true
	}
	seenSub := make(map[netip.Prefix]bool, len(mappings))
	out := make([]SiteMapping, 0, len(mappings))
	for _, m := range mappings {
		if !m.Subnet.IsValid() || !m.MappedTo.IsValid() {
			return nil, fmt.Errorf("%w: invalid prefix", ErrInvalidSiteMapping)
		}
		sub := m.Subnet.Masked()
		dst := m.MappedTo.Masked()
		if !subnetSet[sub] {
			return nil, fmt.Errorf("%w: subnet %s is not in the site", ErrInvalidSiteMapping, sub)
		}
		if seenSub[sub] {
			return nil, fmt.Errorf("%w: duplicate mapping for %s", ErrInvalidSiteMapping, sub)
		}
		seenSub[sub] = true
		if sub.Addr().Is4() != dst.Addr().Is4() || dst.Addr().Is4In6() {
			return nil, fmt.Errorf("%w: %s and %s have different address families", ErrInvalidSiteMapping, sub, dst)
		}
		if sub.Bits() != dst.Bits() {
			return nil, fmt.Errorf("%w: %s and %s must have the same prefix length", ErrInvalidSiteMapping, sub, dst)
		}
		out = append(out, SiteMapping{Subnet: sub, MappedTo: dst})
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if routesOverlap(out[i].MappedTo, out[j].MappedTo) {
				return nil, fmt.Errorf("%w: mapped prefixes %s and %s overlap", ErrInvalidSiteMapping, out[i].MappedTo, out[j].MappedTo)
			}
		}
	}
	return out, nil
}

func prepareSite(site Site) ([]netip.Prefix, []SiteMapping, []netip.Prefix, error) {
	if site.Mode != api.SiteModeNAT && site.Mode != api.SiteModeRouted {
		return nil, nil, nil, fmt.Errorf("%w: mode must be nat or routed", ErrInvalidRoute)
	}
	subnets, err := normalizeAndCheckInternalOverlap(site.Subnets)
	if err != nil {
		return nil, nil, nil, err
	}
	mappings, err := validateSiteMappings(site.Mode, subnets, site.Mappings)
	if err != nil {
		return nil, nil, nil, err
	}
	rawRoutes := Site{Subnets: subnets, Mappings: mappings}.Routes()
	routes, err := normalizeAndCheckInternalOverlap(rawRoutes)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(routes) != len(rawRoutes) {
		return nil, nil, nil, fmt.Errorf("%w: mapped prefix overlaps another subnet of the site", ErrRouteOverlap)
	}
	return subnets, mappings, routes, nil
}

func mappingsEqual(a, b []SiteMapping) bool {
	setA := make(map[SiteMapping]struct{}, len(a))
	for _, m := range a {
		setA[SiteMapping{Subnet: m.Subnet.Masked(), MappedTo: m.MappedTo.Masked()}] = struct{}{}
	}
	setB := make(map[SiteMapping]struct{}, len(b))
	for _, m := range b {
		if !m.Subnet.IsValid() || !m.MappedTo.IsValid() {
			return false
		}
		setB[SiteMapping{Subnet: m.Subnet.Masked(), MappedTo: m.MappedTo.Masked()}] = struct{}{}
	}
	if len(setA) != len(setB) {
		return false
	}
	for k := range setA {
		if _, ok := setB[k]; !ok {
			return false
		}
	}
	return true
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func checkSiteConnectorsTx(ctx context.Context, tx *txh, tenantID, siteID string, connectors []string) error {
	if len(connectors) > api.MaxSiteConnectors {
		return fmt.Errorf("%w: at most %d connectors", ErrSiteFull, api.MaxSiteConnectors)
	}
	for _, devID := range connectors {
		var devTenant string
		var revoked bool
		err := tx.QueryRowContext(ctx, `SELECT tenant_id, revoked FROM devices WHERE id = ?`, devID).Scan(&devTenant, &revoked)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: device %s not found", ErrInvalidSiteConnector, devID)
		}
		if err != nil {
			return mapErr(err)
		}
		if devTenant != tenantID {
			return fmt.Errorf("%w: device %s not found", ErrInvalidSiteConnector, devID)
		}
		if revoked {
			return fmt.Errorf("%w: device %s is revoked", ErrInvalidSiteConnector, devID)
		}
		var otherSite string
		err = tx.QueryRowContext(ctx, `SELECT site_id FROM site_connectors WHERE device_id = ?`, devID).Scan(&otherSite)
		if err == nil && otherSite != siteID {
			return fmt.Errorf("%w: device %s belongs to site %s", ErrDeviceInOtherSite, devID, otherSite)
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return mapErr(err)
		}
	}
	return nil
}

func checkRoutedSiteOverlapTx(ctx context.Context, tx *txh, tenantID, excludeSiteID string, connectors []string, norm []netip.Prefix) error {
	if len(norm) == 0 {
		return nil
	}
	member := make(map[string]bool, len(connectors))
	for _, c := range connectors {
		member[c] = true
	}

	// Check device routes of other devices in the tenant.
	// Routes are global on an Edge, so overlaps are checked across tenants, like
	// SetDeviceRoutes does.
	rows, err := tx.QueryContext(ctx, `SELECT device_id, tenant_id, cidr FROM device_routes`)
	if err != nil {
		return mapErr(err)
	}
	var devRoutes []struct {
		dev, tenant string
		cidr        string
	}
	for rows.Next() {
		var r struct {
			dev, tenant string
			cidr        string
		}
		if err := rows.Scan(&r.dev, &r.tenant, &r.cidr); err != nil {
			_ = rows.Close()
			return mapErr(err)
		}
		devRoutes = append(devRoutes, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return mapErr(err)
	}
	_ = rows.Close()

	for _, r := range devRoutes {
		if member[r.dev] {
			continue
		}
		otherP, err := netip.ParsePrefix(r.cidr)
		if err != nil {
			continue
		}
		for _, p := range norm {
			if routesOverlap(p, otherP) {
				return overlapErr(p, otherP, r.tenant == tenantID, "device "+r.dev)
			}
		}
	}

	// Check other routed sites across all tenants.
	srows, err := tx.QueryContext(ctx, `SELECT id, tenant_id, name, routes FROM sites WHERE id != ? AND mode = ?`,
		excludeSiteID, api.SiteModeRouted)
	if err != nil {
		return mapErr(err)
	}
	var otherSites []struct {
		id     string
		tenant string
		name   string
		routes string
	}
	for srows.Next() {
		var r struct {
			id     string
			tenant string
			name   string
			routes string
		}
		if err := srows.Scan(&r.id, &r.tenant, &r.name, &r.routes); err != nil {
			_ = srows.Close()
			return mapErr(err)
		}
		otherSites = append(otherSites, r)
	}
	if err := srows.Err(); err != nil {
		_ = srows.Close()
		return mapErr(err)
	}
	_ = srows.Close()

	for _, os := range otherSites {
		ps, err := parsePrefixes(os.routes)
		if err != nil {
			continue
		}
		for _, otherP := range ps {
			for _, p := range norm {
				if routesOverlap(p, otherP) {
					return overlapErr(p, otherP, os.tenant == tenantID, "site "+os.name)
				}
			}
		}
	}
	return nil
}

// CreateSite inserts a new branch site and any initial connectors in one transaction.
func (s *Store) CreateSite(ctx context.Context, site Site, now time.Time) (Site, error) {
	if now.IsZero() {
		now = time.Now()
	}
	norm, mappings, routes, err := prepareSite(site)
	if err != nil {
		return Site{}, err
	}
	conns := dedupeSorted(site.Connectors)
	ts := now.Unix()
	t := time.Unix(ts, 0).UTC()

	err = s.tx(ctx, func(tx *txh) error {
		if err := checkSiteConnectorsTx(ctx, tx, site.TenantID, site.ID, conns); err != nil {
			return err
		}
		if site.Mode == api.SiteModeRouted {
			if err := checkRoutedSiteOverlapTx(ctx, tx, site.TenantID, "", conns, routes); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO sites(id, tenant_id, name, subnets, mappings, routes, mode, egress, active, epoch, active_at, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', 0, 0, ?, ?)`,
			site.ID, site.TenantID, site.Name, formatPrefixes(norm), formatMappings(mappings), formatPrefixes(routes), site.Mode, boolInt(site.Egress), ts, ts); err != nil {
			return mapErr(err)
		}
		for _, devID := range conns {
			if _, err := tx.ExecContext(ctx, `INSERT INTO site_connectors(site_id, device_id) VALUES (?, ?)`, site.ID, devID); err != nil {
				return mapErr(err)
			}
		}
		return nil
	})
	if err != nil {
		return Site{}, err
	}
	site.Subnets = norm
	site.Mappings = mappings
	site.Connectors = conns
	site.Active = ""
	site.Epoch = 0
	site.ActiveAt = time.Time{}
	site.CreatedAt = t
	site.UpdatedAt = t
	return site, nil
}

func scanSiteRow(sc interface{ Scan(...any) error }) (Site, error) {
	var st Site
	var rawSubnets, rawMappings string
	var egress, epoch, activeAt, createdAt, updatedAt int64
	if err := sc.Scan(&st.ID, &st.TenantID, &st.Name, &rawSubnets, &rawMappings, &st.Mode, &egress, &st.Active, &epoch, &activeAt, &createdAt, &updatedAt); err != nil {
		return Site{}, err
	}
	ps, err := parsePrefixes(rawSubnets)
	if err != nil {
		return Site{}, err
	}
	ms, err := parseMappings(rawMappings)
	if err != nil {
		return Site{}, err
	}
	st.Egress = egress != 0
	st.Subnets = ps
	st.Mappings = ms
	st.Epoch = uint64(epoch) //nolint:gosec // G115: epoch is non-negative
	st.ActiveAt = timeFromUnix(activeAt)
	st.CreatedAt = time.Unix(createdAt, 0).UTC()
	st.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return st, nil
}

const siteCols = `id, tenant_id, name, subnets, mappings, mode, egress, active, epoch, active_at, created_at, updated_at`

func (s *Store) siteConnectors(ctx context.Context, siteID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id FROM site_connectors WHERE site_id = ? ORDER BY device_id`, siteID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, id)
	}
	return out, mapErr(rows.Err())
}

// GetSite returns a site of tenantID by ID.
func (s *Store) GetSite(ctx context.Context, tenantID, siteID string) (Site, error) {
	st, err := scanSiteRow(s.db.QueryRowContext(ctx, `SELECT `+siteCols+` FROM sites WHERE tenant_id = ? AND id = ?`, tenantID, siteID))
	if err != nil {
		return Site{}, mapErr(err)
	}
	st.Connectors, err = s.siteConnectors(ctx, st.ID)
	if err != nil {
		return Site{}, err
	}
	return st, nil
}

// ListSites returns all sites of tenantID ordered by name, then ID.
func (s *Store) ListSites(ctx context.Context, tenantID string) ([]Site, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+siteCols+` FROM sites WHERE tenant_id = ? ORDER BY name, id`, tenantID)
	if err != nil {
		return nil, mapErr(err)
	}
	sites := []Site{}
	for rows.Next() {
		st, err := scanSiteRow(rows)
		if err != nil {
			_ = rows.Close()
			return nil, mapErr(err)
		}
		sites = append(sites, st)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, mapErr(err)
	}
	_ = rows.Close()

	if len(sites) == 0 {
		return sites, nil
	}
	byID := make(map[string]int, len(sites))
	for i := range sites {
		sites[i].Connectors = []string{}
		byID[sites[i].ID] = i
	}
	crows, err := s.db.QueryContext(ctx, `SELECT sc.site_id, sc.device_id
		FROM site_connectors sc
		JOIN sites s ON s.id = sc.site_id
		WHERE s.tenant_id = ?
		ORDER BY sc.site_id, sc.device_id`, tenantID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = crows.Close() }()
	for crows.Next() {
		var siteID, devID string
		if err := crows.Scan(&siteID, &devID); err != nil {
			return nil, mapErr(err)
		}
		if idx, ok := byID[siteID]; ok {
			sites[idx].Connectors = append(sites[idx].Connectors, devID)
		}
	}
	return sites, mapErr(crows.Err())
}

// UpdateSite atomically updates a site's name, subnets, mappings, mode and connector list.
// If the previously active connector is removed from Connectors, Active is cleared.
func (s *Store) UpdateSite(ctx context.Context, site Site, now time.Time) (Site, error) {
	if now.IsZero() {
		now = time.Now()
	}
	norm, mappings, routes, err := prepareSite(site)
	if err != nil {
		return Site{}, err
	}
	conns := dedupeSorted(site.Connectors)
	ts := now.Unix()

	var out Site
	err = s.tx(ctx, func(tx *txh) error {
		cur, err := scanSiteRow(tx.QueryRowContext(ctx, `SELECT `+siteCols+` FROM sites WHERE tenant_id = ? AND id = ?`, site.TenantID, site.ID))
		if err != nil {
			return mapErr(err)
		}
		if err := checkSiteConnectorsTx(ctx, tx, site.TenantID, site.ID, conns); err != nil {
			return err
		}
		if site.Mode == api.SiteModeRouted {
			if err := checkRoutedSiteOverlapTx(ctx, tx, site.TenantID, site.ID, conns, routes); err != nil {
				return err
			}
		}
		active := cur.Active
		activeAt := unixOrZero(cur.ActiveAt)
		if active != "" && !slices.Contains(conns, active) {
			active = ""
			activeAt = 0
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE sites SET name = ?, subnets = ?, mappings = ?, routes = ?, mode = ?, egress = ?, active = ?, active_at = ?, updated_at = ?
			 WHERE tenant_id = ? AND id = ?`,
			site.Name, formatPrefixes(norm), formatMappings(mappings), formatPrefixes(routes), site.Mode, boolInt(site.Egress), active, activeAt, ts, site.TenantID, site.ID); err != nil {
			return mapErr(err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM site_connectors WHERE site_id = ?`, site.ID); err != nil {
			return mapErr(err)
		}
		for _, devID := range conns {
			if _, err := tx.ExecContext(ctx, `INSERT INTO site_connectors(site_id, device_id) VALUES (?, ?)`, site.ID, devID); err != nil {
				return mapErr(err)
			}
		}
		out = Site{
			ID:         site.ID,
			TenantID:   site.TenantID,
			Name:       site.Name,
			Subnets:    norm,
			Mappings:   mappings,
			Mode:       site.Mode,
			Egress:     site.Egress,
			Connectors: conns,
			Active:     active,
			Epoch:      cur.Epoch,
			ActiveAt:   timeFromUnix(activeAt),
			CreatedAt:  cur.CreatedAt,
			UpdatedAt:  time.Unix(ts, 0).UTC(),
		}
		return nil
	})
	if err != nil {
		return Site{}, err
	}
	return out, nil
}

// DeleteSite deletes a site of tenantID. Its connectors stay enrolled as devices.
func (s *Store) DeleteSite(ctx context.Context, tenantID, siteID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sites WHERE tenant_id = ? AND id = ?`, tenantID, siteID)
	return affected(res, err)
}

func findSiteByRefTx(ctx context.Context, tx *txh, tenantID, ref string) (Site, error) {
	st, err := scanSiteRow(tx.QueryRowContext(ctx, `SELECT `+siteCols+` FROM sites WHERE tenant_id = ? AND id = ?`, tenantID, ref))
	if err == nil {
		return st, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Site{}, mapErr(err)
	}
	st, err = scanSiteRow(tx.QueryRowContext(ctx, `SELECT `+siteCols+` FROM sites WHERE tenant_id = ? AND name = ?`, tenantID, ref))
	if err != nil {
		return Site{}, mapErr(err)
	}
	return st, nil
}

// ClaimSiteActive marks deviceID as the active connector of siteRef (matched by ID or name
// in tenantID). It returns ErrSiteForbidden if the site does not exist in tenantID or
// deviceID is not one of its connectors, and ErrSiteMappingMismatch if mappings differ from
// the site's mappings (ADR-0051).
//
// Calling it when deviceID is already active is idempotent (changed = false). Switching away
// from another active connector within antiFlap of the last change is refused when the
// current active connector still has a live session in edge_sessions (within sessionTTL),
// returning the unchanged site with changed = false.
func (s *Store) ClaimSiteActive(ctx context.Context, tenantID, siteRef, deviceID string, mappings []SiteMapping, now time.Time, antiFlap, sessionTTL time.Duration) (Site, bool, error) {
	if now.IsZero() {
		now = time.Now()
	}
	var out Site
	var changed bool
	err := s.tx(ctx, func(tx *txh) error {
		st, err := findSiteByRefTx(ctx, tx, tenantID, siteRef)
		if errors.Is(err, ErrNotFound) {
			return ErrSiteForbidden
		}
		if err != nil {
			return err
		}
		var one int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM site_connectors WHERE site_id = ? AND device_id = ?`, st.ID, deviceID).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrSiteForbidden
		}
		if err != nil {
			return mapErr(err)
		}
		if !mappingsEqual(st.Mappings, mappings) {
			return ErrSiteMappingMismatch
		}
		if st.Active == deviceID {
			out = st
			return nil
		}
		ts := now.Unix()
		if st.Active != "" && antiFlap > 0 && !st.ActiveAt.IsZero() {
			elapsed := ts - st.ActiveAt.Unix()
			if elapsed >= 0 && elapsed < int64(antiFlap/time.Second) {
				var live int
				err := tx.QueryRowContext(ctx, `SELECT 1 FROM edge_sessions WHERE device_id = ? AND updated_at >= ? LIMIT 1`,
					st.Active, now.Add(-sessionTTL).Unix()).Scan(&live)
				if err == nil {
					out = st
					return nil
				}
				if !errors.Is(err, sql.ErrNoRows) {
					return mapErr(err)
				}
			}
		}
		st.Active = deviceID
		st.Epoch++
		st.ActiveAt = time.Unix(ts, 0).UTC()
		st.UpdatedAt = st.ActiveAt
		if _, err := tx.ExecContext(ctx,
			`UPDATE sites SET active = ?, epoch = ?, active_at = ?, updated_at = ? WHERE id = ?`,
			st.Active, int64(st.Epoch), ts, ts, st.ID); err != nil { //nolint:gosec // G115: epoch is small
			return mapErr(err)
		}
		out = st
		changed = true
		return nil
	})
	if err != nil {
		return Site{}, false, err
	}
	return out, changed, nil
}

// ActiveRoutedSiteRoutes returns the authorised routes of every routed site with a
// non-revoked active connector, grouped by active device ID.
func (s *Store) ActiveRoutedSiteRoutes(ctx context.Context) (map[string][]netip.Prefix, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT s.active, s.routes
		FROM sites s
		JOIN devices d ON d.id = s.active
		WHERE s.mode = ? AND s.active != '' AND d.revoked = 0
		ORDER BY s.active, s.id`, api.SiteModeRouted)
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string][]netip.Prefix)
	for rows.Next() {
		var active, raw string
		if err := rows.Scan(&active, &raw); err != nil {
			return nil, mapErr(err)
		}
		ps, err := parsePrefixes(raw)
		if err != nil {
			return nil, err
		}
		out[active] = append(out[active], ps...)
	}
	return out, mapErr(rows.Err())
}

// joinSiteTx adds deviceID to the site siteRef (ID or name) of tenantID at enrolment. The
// first connector of a site without an active one becomes active.
func joinSiteTx(ctx context.Context, tx *txh, tenantID, siteRef, deviceID string, now time.Time) error {
	st, err := findSiteByRefTx(ctx, tx, tenantID, siteRef)
	if errors.Is(err, ErrNotFound) {
		return ErrSiteNotFound
	}
	if err != nil {
		return err
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM site_connectors WHERE site_id = ?`, st.ID).Scan(&n); err != nil {
		return mapErr(err)
	}
	if n >= api.MaxSiteConnectors {
		return ErrSiteFull
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO site_connectors(site_id, device_id) VALUES (?, ?)`, st.ID, deviceID); err != nil {
		return mapErr(err)
	}
	if st.Active != "" {
		return nil
	}
	ts := now.Unix()
	_, err = tx.ExecContext(ctx, `UPDATE sites SET active = ?, epoch = epoch + 1, active_at = ?, updated_at = ? WHERE id = ?`, deviceID, ts, ts, st.ID)
	return mapErr(err)
}

type routedSite struct {
	tenant, name string
	routes       []netip.Prefix
}

// routedSiteSubnetsTx returns the routes of every routed site that deviceID is not a
// connector of, keyed by site name, for the device route overlap check.
func routedSiteSubnetsTx(ctx context.Context, tx *txh, deviceID string) ([]routedSite, error) {
	rows, err := tx.QueryContext(ctx, `SELECT tenant_id, name, routes FROM sites WHERE mode = ?
		AND id NOT IN (SELECT site_id FROM site_connectors WHERE device_id = ?)`, api.SiteModeRouted, deviceID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()
	var out []routedSite
	for rows.Next() {
		var tenant, name, raw string
		if err := rows.Scan(&tenant, &name, &raw); err != nil {
			return nil, mapErr(err)
		}
		ps, err := parsePrefixes(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, routedSite{tenant: tenant, name: name, routes: ps})
	}
	return out, mapErr(rows.Err())
}

// DeviceSessions returns the most recently updated edge_sessions row for each device in
// deviceIDs, regardless of age.
func (s *Store) DeviceSessions(ctx context.Context, deviceIDs []string) (map[string]DeviceSession, error) {
	out := make(map[string]DeviceSession)
	if len(deviceIDs) == 0 {
		return out, nil
	}
	for ids := range slices.Chunk(deviceIDs, deviceEndpointsChunk) {
		args := make([]any, 0, len(ids))
		for _, id := range ids {
			args = append(args, id)
		}
		rows, err := s.db.QueryContext(ctx, `SELECT device_id, edge_id, updated_at FROM edge_sessions
			WHERE device_id IN (?`+strings.Repeat(", ?", len(ids)-1)+`)
			ORDER BY device_id, updated_at DESC, edge_id ASC`, args...)
		if err != nil {
			return nil, mapErr(err)
		}
		for rows.Next() {
			var devID, edgeID string
			var ts int64
			if err := rows.Scan(&devID, &edgeID, &ts); err != nil {
				_ = rows.Close()
				return nil, mapErr(err)
			}
			if _, ok := out[devID]; !ok {
				out[devID] = DeviceSession{EdgeID: edgeID, UpdatedAt: time.Unix(ts, 0).UTC()}
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, mapErr(err)
		}
		_ = rows.Close()
	}
	return out, nil
}
