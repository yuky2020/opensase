package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// Confirm or undo a policy change (ADR-0072). policy_pending holds at most one row per tenant:
// first the change that waits (reverted = 0), then, if it was undone, the reminder that the
// snapshots must be rebuilt (reverted > 0).

var (
	// ErrPolicyPending is returned for a policy write while another change waits for
	// confirmation.
	ErrPolicyPending = errors.New("store: a policy change waits for confirmation")
	// ErrNoPreviousPolicy is returned for a first policy with a ConfirmBy: there is nothing to
	// go back to.
	ErrNoPreviousPolicy = errors.New("store: no earlier policy to go back to")
)

// Values of policy_versions.erased.
const (
	policyKept      = 0
	policyErased    = 1
	policyErasedLay = 2 // erased for every reader; the content stays only to undo a waiting change
)

// PolicyPending is a policy change that is undone at Deadline unless it is confirmed.
type PolicyPending struct {
	TenantID string
	Version  uint64
	RevertTo uint64
	Deadline time.Time
}

func scanPolicyPending(scan func(...any) error) (PolicyPending, error) {
	var p PolicyPending
	var version, to, deadline int64
	if err := scan(&p.TenantID, &version, &to, &deadline); err != nil {
		return PolicyPending{}, mapErr(err)
	}
	p.Version, p.RevertTo, p.Deadline = uint64(version), uint64(to), time.Unix(deadline, 0) //nolint:gosec // G115: counters
	return p, nil
}

// A row whose version is no longer in force was overtaken by a replica that does not know this
// table: it neither blocks a save nor undoes anything.
const policyPendingSelect = `SELECT w.tenant_id, w.version, w.revert_to, w.deadline FROM policy_pending w
	JOIN tenant_policy p ON p.tenant_id = w.tenant_id AND p.version = w.version WHERE w.reverted = 0`

// GetPolicyPending returns the change of a tenant that waits for confirmation, or ErrNotFound.
func (s *Store) GetPolicyPending(ctx context.Context, tenantID string) (PolicyPending, error) {
	return scanPolicyPending(s.db.QueryRowContext(ctx, policyPendingSelect+` AND w.tenant_id = ?`, tenantID).Scan)
}

// DuePolicyPending returns the changes whose deadline is not after now.
func (s *Store) DuePolicyPending(ctx context.Context, now time.Time) ([]PolicyPending, error) {
	rows, err := s.db.QueryContext(ctx, policyPendingSelect+` AND w.deadline <= ? ORDER BY w.tenant_id`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []PolicyPending
	for rows.Next() {
		p, err := scanPolicyPending(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func policyPendingTx(ctx context.Context, tx *txh, tenantID string) (PolicyPending, error) {
	return scanPolicyPending(tx.QueryRowContext(ctx, policyPendingSelect+` AND w.tenant_id = ?`, tenantID).Scan)
}

// addPolicyPendingTx records that version waits, and that the undo goes back to the policy raw,
// which was in force as version to.
func (s *Store) addPolicyPendingTx(ctx context.Context, tx *txh, tenantID string, version, to uint64, raw []byte, deadline time.Time) error {
	if err := dropPolicyContentTx(ctx, tx, tenantID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO policy_pending(tenant_id, version, revert_to, deadline, reverted) VALUES (?, ?, ?, ?, 0)
		ON CONFLICT(tenant_id) DO UPDATE SET version = excluded.version, revert_to = excluded.revert_to, deadline = excluded.deadline, reverted = 0`,
		tenantID, int64(version), int64(to), deadline.Unix()); err != nil { //nolint:gosec // G115: counters
		return err
	}
	// The history may have lost the content of the policy in force: the undo needs it.
	content, err := packPolicy(s.sealer, tenantID, to, raw)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE policy_versions SET erased = ?, content = ? WHERE tenant_id = ? AND version = ? AND erased = ?`,
		policyErasedLay, content, tenantID, int64(to), policyErased) //nolint:gosec // G115: counter
	return err
}

// dropPolicyContentTx removes the content kept only for an undo.
func dropPolicyContentTx(ctx context.Context, tx *txh, tenantID string) error {
	_, err := tx.ExecContext(ctx, `UPDATE policy_versions SET erased = ?, content = ? WHERE tenant_id = ? AND erased = ?`,
		policyErased, []byte{}, tenantID, policyErasedLay)
	return err
}

// ConfirmPolicy keeps the change that waits. ErrNotFound if version does not wait.
func (s *Store) ConfirmPolicy(ctx context.Context, tenantID string, version uint64) error {
	return s.tx(ctx, func(tx *txh) error {
		p, err := policyPendingTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if p.Version != version {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM policy_pending WHERE tenant_id = ?`, tenantID); err != nil {
			return err
		}
		return dropPolicyContentTx(ctx, tx, tenantID)
	})
}

// RevertPolicy undoes the change that waits: the policy that was in force before it becomes a
// new version. It is not validated again, because it was in force until the change.
// ErrNotFound if version does not wait. After it, the caller rebuilds the snapshots and calls
// PolicyRevertDone; until then RevertedPolicies returns the tenant.
func (s *Store) RevertPolicy(ctx context.Context, tenantID string, version uint64, change PolicyChange) (PolicyVersion, api.TenantPolicy, error) {
	if change.At.IsZero() {
		change.At = time.Now()
	}
	change.Origin = api.PolicyOriginRevert
	var out PolicyVersion
	var policy api.TenantPolicy
	err := s.tx(ctx, func(tx *txh) error {
		p, err := policyPendingTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if p.Version != version {
			return ErrNotFound
		}
		var content, sum []byte
		var erased int64
		if err := tx.QueryRowContext(ctx, `SELECT content, sha256, erased FROM policy_versions WHERE tenant_id = ? AND version = ?`,
			tenantID, int64(p.RevertTo)).Scan(&content, &sum, &erased); err != nil { //nolint:gosec // G115: counter
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("store: policy version %d is missing", p.RevertTo)
			}
			return err
		}
		raw, err := s.readPolicyContent(tenantID, p.RevertTo, content, sum)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &policy); err != nil {
			return fmt.Errorf("store: decode policy version %d: %w", p.RevertTo, err)
		}
		change.RestoredFrom = p.RevertTo
		if out, err = s.writePolicyTx(ctx, tx, tenantID, raw, change); err != nil {
			return err
		}
		if erased != policyKept { // the copy names an erased user, as its source does
			if _, err := tx.ExecContext(ctx, `UPDATE policy_versions SET erased = ? WHERE tenant_id = ? AND version = ?`,
				policyErasedLay, tenantID, int64(out.Version)); err != nil { //nolint:gosec // G115: counter
				return err
			}
			out.Erased = true
		}
		if _, err := tx.ExecContext(ctx, `UPDATE policy_pending SET reverted = ? WHERE tenant_id = ?`, int64(out.Version), tenantID); err != nil { //nolint:gosec // G115: counter
			return err
		}
		return dropPolicyContentTx(ctx, tx, tenantID)
	})
	if err != nil {
		return PolicyVersion{}, api.TenantPolicy{}, err
	}
	return out, policy, nil
}

// RevertedPolicies returns the tenants whose policy was undone and whose snapshots may not be
// rebuilt yet, with the version that undid the change.
func (s *Store) RevertedPolicies(ctx context.Context) (map[string]uint64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tenant_id, reverted FROM policy_pending WHERE reverted > 0`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]uint64{}
	for rows.Next() {
		var t string
		var v int64
		if err := rows.Scan(&t, &v); err != nil {
			return nil, err
		}
		out[t] = uint64(v) //nolint:gosec // G115: counter
	}
	return out, rows.Err()
}

// PolicyRevertDone records that the snapshots were rebuilt after version undid a change.
func (s *Store) PolicyRevertDone(ctx context.Context, tenantID string, version uint64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM policy_pending WHERE tenant_id = ? AND reverted = ?`, tenantID, int64(version)) //nolint:gosec // G115: counter
	return err
}
