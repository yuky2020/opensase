package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// Policy history (ADR-0071): every write of a tenant policy keeps a version, in the same
// transaction. The version number is tenant_policy.version.

// maxPolicyJSON bounds a decompressed version; the admin API accepts far smaller policies.
const maxPolicyJSON = 64 << 20

// ErrPolicyErased is returned for a version whose content was removed by EraseUser.
var ErrPolicyErased = errors.New("store: the content of this policy version was erased")

// PolicyChange describes a write of a tenant policy.
type PolicyChange struct {
	At           time.Time // zero: now
	Actor        string    // as in AuditEntry
	Note         string
	Origin       string // api.PolicyOrigin*; "" is api.PolicyOriginSave
	RestoredFrom uint64 // with api.PolicyOriginRestore and api.PolicyOriginRevert

	// ConfirmBy, if set, undoes the change at that time unless ConfirmPolicy is called
	// (ADR-0072). It is not part of the metadata of a version.
	ConfirmBy time.Time
}

// PolicyVersion is the metadata of one version of a tenant policy.
type PolicyVersion struct {
	Version uint64
	PolicyChange
	SHA256  []byte // of the JSON form of the policy
	Erased  bool
	Current bool
}

func aadPolicyVersion(tenantID string, version uint64) string {
	return "policy-version:" + tenantID + ":" + strconv.FormatUint(version, 10)
}

func packPolicy(sl Sealer, tenantID string, version uint64, raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return sealBytes(sl, aadPolicyVersion(tenantID, version), buf.Bytes())
}

func unpackPolicy(sl Sealer, tenantID string, version uint64, content []byte) ([]byte, error) {
	pt, err := openBytes(sl, aadPolicyVersion(tenantID, version), content)
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(pt))
	if err != nil {
		return nil, fmt.Errorf("store: policy version: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(zr, maxPolicyJSON+1))
	if err != nil {
		return nil, fmt.Errorf("store: policy version: %w", err)
	}
	if len(raw) > maxPolicyJSON {
		return nil, errors.New("store: policy version is too large")
	}
	return raw, nil
}

func (s *Store) addPolicyVersion(ctx context.Context, tx *txh, tenantID string, version uint64, raw []byte, c PolicyChange) (PolicyVersion, error) {
	content, err := packPolicy(s.sealer, tenantID, version, raw)
	if err != nil {
		return PolicyVersion{}, err
	}
	sum := sha256.Sum256(raw)
	_, err = tx.ExecContext(ctx, `INSERT INTO policy_versions(tenant_id, version, at, actor, note, origin, restored_from, sha256, content)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tenantID, int64(version), c.At.Unix(), c.Actor, c.Note, c.Origin, int64(c.RestoredFrom), sum[:], content) //nolint:gosec // G115: counters
	return PolicyVersion{Version: version, PolicyChange: c, SHA256: sum[:], Current: true}, err
}

// baselinePolicyVersion keeps the current policy as a version if it has none: it was written
// before the history existed, or by a replica that does not know it.
func (s *Store) baselinePolicyVersion(ctx context.Context, tx *txh, tenantID string) error {
	var raw string
	var version, at int64
	err := tx.QueryRowContext(ctx, `SELECT policy, version, updated_at FROM tenant_policy p WHERE tenant_id = ?
		AND NOT EXISTS (SELECT 1 FROM policy_versions v WHERE v.tenant_id = p.tenant_id AND v.version = p.version)`, tenantID).Scan(&raw, &version, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = s.addPolicyVersion(ctx, tx, tenantID, uint64(version), []byte(raw), //nolint:gosec // G115: counter
		PolicyChange{At: time.Unix(at, 0), Origin: api.PolicyOriginBaseline})
	return err
}

// RecordPolicyBaselines gives every tenant policy without a version its first one.
func (s *Store) RecordPolicyBaselines(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT tenant_id FROM tenant_policy p
		WHERE NOT EXISTS (SELECT 1 FROM policy_versions v WHERE v.tenant_id = p.tenant_id AND v.version = p.version) ORDER BY tenant_id`)
	if err != nil {
		return err
	}
	var tenants []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			_ = rows.Close()
			return err
		}
		tenants = append(tenants, t)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, t := range tenants {
		if err := s.tx(ctx, func(tx *txh) error { return s.baselinePolicyVersion(ctx, tx, t) }); err != nil {
			return fmt.Errorf("store: first policy version of %s: %w", t, err)
		}
	}
	return nil
}

// UpdateTenantPolicy reads the tenant layer, passes it to update and stores the result with
// its version, in one transaction (issue #66). exists is false when no policy was set; cur is
// then the zero policy. An error from update aborts the write and is returned unchanged. If
// the policy does not change, nothing is written and the current version is returned.
// While a change waits for confirmation, another one is refused with ErrPolicyPending.
//
// The transaction takes the database write lock when it begins (the DSN sets
// _txlock=immediate), so two Control Plane replicas cannot interleave a read and a write:
// this is what makes If-Match safe without a per-process mutex.
func (s *Store) UpdateTenantPolicy(ctx context.Context, tenantID string, change PolicyChange, update func(cur api.TenantPolicy, exists bool) (api.TenantPolicy, error)) (PolicyVersion, error) {
	if change.At.IsZero() {
		change.At = time.Now()
	}
	if change.Origin == "" {
		change.Origin = api.PolicyOriginSave
	}
	var out PolicyVersion
	err := s.tx(ctx, func(tx *txh) error {
		var cur api.TenantPolicy
		var raw string
		var version int64
		exists := true
		switch err := tx.QueryRowContext(ctx, `SELECT policy, version FROM tenant_policy WHERE tenant_id = ?`, tenantID).Scan(&raw, &version); {
		case errors.Is(err, sql.ErrNoRows):
			exists = false
		case err != nil:
			return err
		default:
			if err := json.Unmarshal([]byte(raw), &cur); err != nil {
				return fmt.Errorf("store: decode tenant policy: %w", err)
			}
			if err := s.baselinePolicyVersion(ctx, tx, tenantID); err != nil {
				return err
			}
		}
		// Before update, which may change cur in place.
		before, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		next, err := update(cur, exists)
		if err != nil {
			return err
		}
		b, err := json.Marshal(next)
		if err != nil {
			return err
		}
		if exists && bytes.Equal(before, b) {
			out, err = policyVersion(ctx, tx, tenantID, uint64(version)) //nolint:gosec // G115: counter
			return err
		}
		if _, err := policyPendingTx(ctx, tx, tenantID); err == nil {
			return ErrPolicyPending
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		if !change.ConfirmBy.IsZero() && !exists {
			return ErrNoPreviousPolicy
		}
		// A row left behind by a replica that does not know this table.
		if n, err := execCount(ctx, tx, `DELETE FROM policy_pending WHERE tenant_id = ? AND reverted = 0`, tenantID); err != nil {
			return err
		} else if n > 0 {
			if err := dropPolicyContentTx(ctx, tx, tenantID); err != nil {
				return err
			}
		}
		if out, err = s.writePolicyTx(ctx, tx, tenantID, b, change); err != nil || change.ConfirmBy.IsZero() {
			return err
		}
		return s.addPolicyPendingTx(ctx, tx, tenantID, out.Version, uint64(version), []byte(raw), change.ConfirmBy) //nolint:gosec // G115: counter
	})
	if err != nil {
		return PolicyVersion{}, err
	}
	return out, nil
}

// writePolicyTx puts raw in force as a new version.
func (s *Store) writePolicyTx(ctx context.Context, tx *txh, tenantID string, raw []byte, change PolicyChange) (PolicyVersion, error) {
	var version int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO tenant_policy(tenant_id, policy, updated_at, version) VALUES (?, ?, ?, 1)
		ON CONFLICT(tenant_id) DO UPDATE SET policy = excluded.policy, updated_at = excluded.updated_at, version = tenant_policy.version + 1
		RETURNING version`, tenantID, string(raw), change.At.Unix()).Scan(&version); err != nil {
		return PolicyVersion{}, mapErr(err)
	}
	return s.addPolicyVersion(ctx, tx, tenantID, uint64(version), raw, change) //nolint:gosec // G115: counter
}

const policyVersionCols = `v.version, v.at, v.actor, v.note, v.origin, v.restored_from, v.sha256, v.erased,
	v.version = (SELECT p.version FROM tenant_policy p WHERE p.tenant_id = v.tenant_id)`

func scanPolicyVersion(scan func(...any) error, more ...any) (PolicyVersion, error) {
	var v PolicyVersion
	var version, at, from, erased int64
	var current sql.NullBool
	if err := scan(append([]any{&version, &at, &v.Actor, &v.Note, &v.Origin, &from, &v.SHA256, &erased, &current}, more...)...); err != nil {
		return PolicyVersion{}, mapErr(err)
	}
	v.Version, v.RestoredFrom = uint64(version), uint64(from) //nolint:gosec // G115: counters
	v.At, v.Erased, v.Current = time.Unix(at, 0), erased != 0, current.Bool
	v.SHA256 = bytes.Clone(v.SHA256)
	return v, nil
}

func policyVersion(ctx context.Context, tx *txh, tenantID string, version uint64) (PolicyVersion, error) {
	return scanPolicyVersion(tx.QueryRowContext(ctx, `SELECT `+policyVersionCols+` FROM policy_versions v WHERE v.tenant_id = ? AND v.version = ?`,
		tenantID, int64(version)).Scan) //nolint:gosec // G115: counter
}

// ListPolicyVersions returns up to limit versions, newest first. before > 0 returns only the
// versions older than it.
func (s *Store) ListPolicyVersions(ctx context.Context, tenantID string, before uint64, limit int) ([]PolicyVersion, error) {
	q, args := `SELECT `+policyVersionCols+` FROM policy_versions v WHERE v.tenant_id = ?`, []any{tenantID}
	if before > 0 {
		q, args = q+` AND v.version < ?`, append(args, int64(before)) //nolint:gosec // G115: counter
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY v.version DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []PolicyVersion
	for rows.Next() {
		v, err := scanPolicyVersion(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// GetPolicyVersion returns one version with its policy. ErrNotFound if it does not exist,
// ErrPolicyErased if its content was removed. The content is checked against the fingerprint.
func (s *Store) GetPolicyVersion(ctx context.Context, tenantID string, version uint64) (PolicyVersion, api.TenantPolicy, error) {
	var p api.TenantPolicy
	var content []byte
	v, err := scanPolicyVersion(s.db.QueryRowContext(ctx, `SELECT `+policyVersionCols+`, v.content FROM policy_versions v WHERE v.tenant_id = ? AND v.version = ?`,
		tenantID, int64(version)).Scan, &content) //nolint:gosec // G115: counter
	if err != nil {
		return v, p, err
	}
	if v.Erased {
		return v, p, ErrPolicyErased
	}
	raw, err := s.readPolicyContent(tenantID, version, content, v.SHA256)
	if err != nil {
		return v, p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return v, p, fmt.Errorf("store: decode policy version %d: %w", version, err)
	}
	return v, p, nil
}

// readPolicyContent opens the content of a version and checks it against the fingerprint.
func (s *Store) readPolicyContent(tenantID string, version uint64, content, fingerprint []byte) ([]byte, error) {
	raw, err := unpackPolicy(s.sealer, tenantID, version, content)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(raw); !bytes.Equal(sum[:], fingerprint) {
		return nil, fmt.Errorf("store: policy version %d does not match its fingerprint", version)
	}
	return raw, nil
}

// PrunePolicyVersions deletes the versions saved before t, and always keeps the newest keep
// versions of every tenant.
func (s *Store) PrunePolicyVersions(ctx context.Context, t time.Time, keep int) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM policy_versions WHERE at < ? AND
		(SELECT COUNT(*) FROM policy_versions n WHERE n.tenant_id = policy_versions.tenant_id AND n.version > policy_versions.version) >= ?`,
		t.Unix(), keep)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// policyNames finds a person in a policy: by email anywhere in a text, by user or device ID
// where it is the whole value.
type policyNames struct {
	email string
	ids   []string
}

func (n policyNames) inText(s string) bool {
	for _, id := range n.ids {
		if strings.EqualFold(s, id) {
			return true
		}
	}
	if n.email == "" {
		return false
	}
	s = strings.ToLower(s)
	for from := 0; ; {
		i := strings.Index(s[from:], n.email)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(n.email)
		// "ana@x.example" is not in "joana@x.example" or "ana@x.example.org".
		if (i == 0 || !emailByte(s[i-1])) && (end == len(s) || !emailByte(s[end]) || s[end] == '.' && (end+1 == len(s) || !emailByte(s[end+1]))) {
			return true
		}
		from = i + 1
	}
}

func emailByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c >= 0x80 || strings.IndexByte("._%+-", c) >= 0
}

func (n policyNames) inJSON(v any) bool {
	switch v := v.(type) {
	case string:
		return n.inText(v)
	case []any:
		for _, e := range v {
			if n.inJSON(e) {
				return true
			}
		}
	case map[string]any:
		for k, e := range v {
			if n.inText(k) || n.inJSON(e) {
				return true
			}
		}
	}
	return false
}

// erasePolicyVersionsTx removes the content of the versions that name a person, and the notes
// that do. A version that cannot be read is erased too: nobody could tell what it holds.
func (s *Store) erasePolicyVersionsTx(ctx context.Context, tx *txh, tenantID string, n policyNames) (int64, error) {
	rows, err := tx.QueryContext(ctx, `SELECT version, note FROM policy_versions WHERE tenant_id = ? ORDER BY version`, tenantID)
	if err != nil {
		return 0, err
	}
	type row struct {
		version int64
		note    string
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.version, &r.note); err != nil {
			_ = rows.Close()
			return 0, err
		}
		list = append(list, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	var erased int64
	for _, r := range list {
		if n.inText(r.note) {
			if _, err := tx.ExecContext(ctx, `UPDATE policy_versions SET note = '' WHERE tenant_id = ? AND version = ?`, tenantID, r.version); err != nil {
				return 0, err
			}
		}
		var content []byte
		switch err := tx.QueryRowContext(ctx, `SELECT content FROM policy_versions WHERE tenant_id = ? AND version = ? AND erased = 0`, tenantID, r.version).Scan(&content); {
		case errors.Is(err, sql.ErrNoRows):
			continue
		case err != nil:
			return 0, err
		}
		var doc any
		raw, err := unpackPolicy(s.sealer, tenantID, uint64(r.version), content) //nolint:gosec // G115: counter
		if err == nil {
			err = json.Unmarshal(raw, &doc)
		}
		if err == nil && !n.inJSON(doc) {
			continue
		}
		// A version that a waiting change goes back to is erased for every reader, but keeps its
		// content until the change is confirmed or undone.
		c, err := execCount(ctx, tx, `UPDATE policy_versions SET erased = ? WHERE tenant_id = ? AND version = ?
			AND EXISTS (SELECT 1 FROM policy_pending w WHERE w.tenant_id = policy_versions.tenant_id AND w.revert_to = policy_versions.version AND w.reverted = 0)`,
			policyErasedLay, tenantID, r.version)
		if err == nil && c == 0 {
			c, err = execCount(ctx, tx, `UPDATE policy_versions SET erased = ?, content = ? WHERE tenant_id = ? AND version = ?`, policyErased, []byte{}, tenantID, r.version)
		}
		if err != nil {
			return 0, err
		}
		erased += c
	}
	return erased, nil
}

func rekeyPolicyVersions(ctx context.Context, tx *txh, from, to Sealer) (int, error) {
	type key struct {
		tenantID string
		version  int64
	}
	rows, err := tx.QueryContext(ctx, `SELECT tenant_id, version FROM policy_versions WHERE erased <> ? ORDER BY tenant_id, version`, policyErased)
	if err != nil {
		return 0, err
	}
	var list []key
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.tenantID, &k.version); err != nil {
			_ = rows.Close()
			return 0, err
		}
		list = append(list, k)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	for _, k := range list { // one at a time: the history can be large
		var content []byte
		if err := tx.QueryRowContext(ctx, `SELECT content FROM policy_versions WHERE tenant_id = ? AND version = ?`, k.tenantID, k.version).Scan(&content); err != nil {
			return 0, err
		}
		aad := aadPolicyVersion(k.tenantID, uint64(k.version)) //nolint:gosec // G115: counter
		pt, err := openBytes(from, aad, content)
		if err != nil {
			return 0, err
		}
		ct, err := sealBytes(to, aad, pt)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE policy_versions SET content = ? WHERE tenant_id = ? AND version = ?`, ct, k.tenantID, k.version); err != nil {
			return 0, err
		}
	}
	return len(list), nil
}
