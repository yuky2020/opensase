package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// UserData is what the Control Plane stores about one user (ADR-0036): the user row, groups,
// devices with their posture, update status and the personal rule layer. The flow records and experience
// samples of the user's devices can be many; UserFlows and UserExperience read them. Admin audit entries are not part of it: they
// record what admins did, and the hash chain cannot drop entries.
type UserData struct {
	User         User
	Groups       []string
	Devices      []Device
	Posture      map[string]api.DevicePosture      // by device ID; devices without a report are absent
	UpdateStatus map[string]api.ClientUpdateStatus // by device ID; devices without a report are absent (ADR-0065)
	Rules        *api.UserRules                    // nil if the user never set personal rules
	Identity     *UserIdentity                     // nil if the user never signed in with OpenID Connect
	Signals      []SignalEvent                     // security events about the user (ADR-0066), newest first
}

// userDevices selects the IDs of a user's devices, revoked ones included.
const userDevices = `SELECT id FROM devices WHERE tenant_id = ? AND user_id = ?`

// ExportUser returns the stored data of a user, without flows and samples. ErrNotFound if the user does not exist.
func (s *Store) ExportUser(ctx context.Context, tenantID, userID string) (UserData, error) {
	var d UserData
	var err error
	if d.User, err = s.GetUser(ctx, tenantID, userID); err != nil {
		return d, err
	}
	if d.Groups, err = s.UserGroups(ctx, userID); err != nil {
		return d, err
	}
	if d.Devices, err = s.ListDevices(ctx, DeviceFilter{TenantID: tenantID, UserID: userID, IncludeRevoked: true}); err != nil {
		return d, err
	}
	d.Posture = map[string]api.DevicePosture{}
	d.UpdateStatus = map[string]api.ClientUpdateStatus{}
	for _, dev := range d.Devices {
		p, err := s.DevicePosture(ctx, dev.ID)
		if err == nil {
			d.Posture[dev.ID] = p
		} else if !errors.Is(err, ErrNotFound) {
			return d, err
		}
		st, err := s.ClientUpdateStatus(ctx, dev.ID)
		if err == nil {
			d.UpdateStatus[dev.ID] = st
		} else if !errors.Is(err, ErrNotFound) {
			return d, err
		}
	}
	switch r, err := s.GetUserRules(ctx, tenantID, userID); {
	case err == nil:
		d.Rules = &r
	case !errors.Is(err, ErrNotFound):
		return d, err
	}
	switch id, err := s.GetUserIdentity(ctx, tenantID, userID); {
	case err == nil:
		d.Identity = &id
	case !errors.Is(err, ErrNotFound):
		return d, err
	}
	for before := int64(0); ; {
		page, err := s.ListSignalEvents(ctx, tenantID, userID, before, exportPage)
		if err != nil {
			return d, err
		}
		d.Signals = append(d.Signals, page...)
		if len(page) < exportPage {
			return d, nil
		}
		before = page[len(page)-1].ID
	}
}

// exportPage is how many records UserFlows and UserExperience read at a time.
const exportPage = 500

// UserFlows calls yield with the flow records of a user's devices, oldest first, in pages.
// No query is open while yield runs: SQLite has one connection, and a slow reader of the
// export must not hold it. Records removed or added meanwhile are left out or included.
// It stops at the first error of yield and returns it.
func (s *Store) UserFlows(ctx context.Context, tenantID, userID string, yield func([]api.FlowRecord) error) error {
	var last int64
	for {
		page, next, err := s.userFlowsPage(ctx, tenantID, userID, last)
		if err != nil {
			return err
		}
		if len(page) > 0 {
			if err := yield(page); err != nil {
				return err
			}
		}
		if len(page) < exportPage {
			return nil
		}
		last = next
	}
}

func (s *Store) userFlowsPage(ctx context.Context, tenantID, userID string, after int64) ([]api.FlowRecord, int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, record, alert FROM flows
		WHERE tenant_id = ? AND id > ? AND device_id IN (`+userDevices+`) ORDER BY id LIMIT ?`,
		tenantID, after, tenantID, userID, exportPage)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []api.FlowRecord
	for rows.Next() {
		var raw string
		var alertCol sql.NullString
		if err := rows.Scan(&after, &raw, &alertCol); err != nil {
			return nil, 0, err
		}
		var f api.FlowRecord
		if err := json.Unmarshal([]byte(raw), &f); err != nil {
			return nil, 0, fmt.Errorf("store: decode flow record: %w", err)
		}
		if f.Alert == nil && alertCol.Valid && alertCol.String != "" {
			var a api.FlowAlert
			if err := json.Unmarshal([]byte(alertCol.String), &a); err != nil {
				return nil, 0, fmt.Errorf("store: decode flow alert: %w", err)
			}
			f.Alert = &a
		}
		out = append(out, f)
	}
	return out, after, rows.Err()
}

// UserExperience is UserFlows for the experience samples of a user's devices.
func (s *Store) UserExperience(ctx context.Context, tenantID, userID string, yield func([]ExperienceRow) error) error {
	at, id := int64(math.MinInt64), int64(0)
	for {
		page, nextAt, nextID, err := s.userExperiencePage(ctx, tenantID, userID, at, id)
		if err != nil {
			return err
		}
		if len(page) > 0 {
			if err := yield(page); err != nil {
				return err
			}
		}
		if len(page) < exportPage {
			return nil
		}
		at, id = nextAt, nextID
	}
}

func (s *Store) userExperiencePage(ctx context.Context, tenantID, userID string, at, id int64) ([]ExperienceRow, int64, int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, device_id, edge_id, at, rtt_ms, loss_pct, dns_ms, network FROM experience_samples
		WHERE tenant_id = ? AND at >= ? AND (at > ? OR id > ?) AND device_id IN (`+userDevices+`) ORDER BY at, id LIMIT ?`,
		tenantID, at, at, id, tenantID, userID, exportPage)
	if err != nil {
		return nil, 0, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []ExperienceRow
	for rows.Next() {
		var r ExperienceRow
		if err := rows.Scan(&id, &r.DeviceID, &r.EdgeID, &at, &r.RTTms, &r.LossPct, &r.DNSms, &r.Network); err != nil {
			return nil, 0, 0, err
		}
		r.At = time.Unix(at, 0).UTC()
		out = append(out, r)
	}
	return out, at, id, rows.Err()
}

// Erased counts what EraseUser deleted.
type Erased struct {
	Devices    []string // IDs of the deleted devices; their certificates no longer authenticate
	Flows      int64
	Experience int64
	// PolicyVersions is how many versions in the policy history lost their content, because
	// they named the user or one of their devices.
	PolicyVersions int64
}

// EraseUser deletes a user and everything stored about them in one transaction: flow records
// and experience samples of their devices (which have no foreign key and would otherwise
// stay until retention removes them), then the user row, which cascades to devices, posture,
// routes, mesh candidates, provisioning keys, groups, provider identity, the link to security
// events and personal rules. The versions of the policy history that name the user keep only
// their metadata; the policy in force is not changed. ErrNotFound if the user does not exist;
// nothing is deleted then.
func (s *Store) EraseUser(ctx context.Context, tenantID, userID string) (Erased, error) {
	var e Erased
	err := s.tx(ctx, func(tx *txh) error {
		var email string
		if err := tx.QueryRowContext(ctx, `SELECT email FROM users WHERE tenant_id = ? AND id = ?`, tenantID, userID).Scan(&email); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		rows, err := tx.QueryContext(ctx, userDevices+` ORDER BY created_at, id`, tenantID, userID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			e.Devices = append(e.Devices, id)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if e.Flows, err = execCount(ctx, tx, `DELETE FROM flows WHERE tenant_id = ? AND device_id IN (`+userDevices+`)`, tenantID, tenantID, userID); err != nil {
			return err
		}
		if e.Experience, err = execCount(ctx, tx, `DELETE FROM experience_samples WHERE tenant_id = ? AND device_id IN (`+userDevices+`)`, tenantID, tenantID, userID); err != nil {
			return err
		}
		names := policyNames{email: strings.ToLower(email), ids: append([]string{userID}, e.Devices...)}
		if e.PolicyVersions, err = s.erasePolicyVersionsTx(ctx, tx, tenantID, names); err != nil {
			return err
		}
		if err := releaseDevicesTx(ctx, tx, e.Devices); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM users WHERE tenant_id = ? AND id = ?`, tenantID, userID)
		return err
	})
	if err != nil {
		return Erased{}, mapErr(err)
	}
	return e, nil
}

func execCount(ctx context.Context, tx *txh, q string, args ...any) (int64, error) {
	res, err := tx.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
