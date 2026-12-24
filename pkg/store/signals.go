package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

func init() {
	copyTables = append(copyTables,
		struct{ name, identity, order string }{"user_idp", "", "user_id"},
		struct{ name, identity, order string }{"tenant_signals", "", "tenant_id"},
		struct{ name, identity, order string }{"signal_events", "id", "id"},
		struct{ name, identity, order string }{"signal_event_users", "", "event_id, user_id"},
	)
}

// UserIdentity is who a user is at the tenant's OpenID provider (ADR-0066).
type UserIdentity struct {
	Issuer, Subject string
}

// SetUserIdentity stores the identity of a user's sign-in at an OpenID provider, in place of an
// earlier one. A local user (ADR-0061) never gets one: nothing is stored, without an error.
func (s *Store) SetUserIdentity(ctx context.Context, tenantID, userID string, id UserIdentity, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO user_idp(user_id, tenant_id, issuer, subject, updated_at)
		SELECT id, tenant_id, ?, ?, ? FROM users WHERE tenant_id = ? AND id = ?
			AND NOT EXISTS (SELECT 1 FROM local_accounts l WHERE l.user_id = users.id)
		ON CONFLICT(user_id) DO UPDATE SET issuer = excluded.issuer, subject = excluded.subject,
			updated_at = excluded.updated_at`,
		id.Issuer, id.Subject, at.Unix(), tenantID, userID)
	return mapErr(err)
}

// GetUserIdentity returns the stored identity of a user. ErrNotFound if there is none.
func (s *Store) GetUserIdentity(ctx context.Context, tenantID, userID string) (UserIdentity, error) {
	var id UserIdentity
	err := s.db.QueryRowContext(ctx, `SELECT issuer, subject FROM user_idp WHERE tenant_id = ? AND user_id = ?`, tenantID, userID).
		Scan(&id.Issuer, &id.Subject)
	return id, mapErr(err)
}

// SignalStream is a tenant's stream of security events at its identity provider (ADR-0066).
type SignalStream struct {
	TenantID     string
	Issuer       string
	StreamID     string
	TokenURL     string
	ClientID     string
	ClientSecret string
	MatchEmail   bool
	UpdatedAt    time.Time
	// Revision is a new random value for every save; the store sets it.
	Revision string
	Status   SignalStatus // read only
}

// SignalStatus is the state of a stream since its configuration was saved. Times are zero if
// it did not happen yet.
type SignalStatus struct {
	LastPollAt, LastSuccessAt time.Time
	LastError                 string // "" after a success
	Refused                   int64  // event tokens that failed the checks
	LastRefusedAt             time.Time
	LastRefused               string // why
}

const signalStreamCols = `tenant_id, issuer, stream_id, token_url, client_id, client_secret, match_email, updated_at, revision, last_poll_at, last_success_at, last_error, refused, last_refused_at, last_refused` //nolint:gosec // G101: column list, not a credential

func (s *Store) scanSignalStream(sc interface{ Scan(...any) error }) (SignalStream, error) {
	var c SignalStream
	var match, updated, poll, success, refused int64
	err := sc.Scan(&c.TenantID, &c.Issuer, &c.StreamID, &c.TokenURL, &c.ClientID, &c.ClientSecret, &match, &updated,
		&c.Revision, &poll, &success, &c.Status.LastError, &c.Status.Refused, &refused, &c.Status.LastRefused)
	if err != nil {
		return SignalStream{}, mapErr(err)
	}
	c.MatchEmail = match != 0
	c.UpdatedAt = time.Unix(updated, 0).UTC()
	c.Status.LastPollAt, c.Status.LastSuccessAt, c.Status.LastRefusedAt = timeOrZero(poll), timeOrZero(success), timeOrZero(refused)
	c.ClientSecret, err = openText(s.sealer, aadSignalsSecret(c.TenantID), c.ClientSecret)
	return c, err
}

func timeOrZero(unix int64) time.Time {
	if unix == 0 {
		return time.Time{}
	}
	return time.Unix(unix, 0).UTC()
}

// UpdateSignalStream reads the tenant's stream, passes it to update (nil if there is none) and
// stores the result with an empty status, in one transaction. An error from update aborts the
// write and is returned unchanged. ErrNotFound if the tenant does not exist.
func (s *Store) UpdateSignalStream(ctx context.Context, tenantID string, update func(cur *SignalStream) (SignalStream, error)) (SignalStream, error) {
	var next SignalStream
	err := s.tx(ctx, func(tx *txh) error {
		var cur *SignalStream
		switch c, err := s.getSignalStream(ctx, tx, tenantID); {
		case err == nil:
			cur = &c
		case !errors.Is(err, ErrNotFound):
			return err
		}
		var err error
		if next, err = update(cur); err != nil {
			return err
		}
		next.TenantID, next.Revision, next.Status = tenantID, newRevision(), SignalStatus{}
		secret, err := sealText(s.sealer, aadSignalsSecret(tenantID), next.ClientSecret)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tenant_signals WHERE tenant_id = ?`, tenantID); err != nil {
			return err
		}
		return affected(tx.ExecContext(ctx, `INSERT INTO tenant_signals(tenant_id, issuer, stream_id, token_url, client_id, client_secret, match_email, updated_at, revision)
			SELECT id, ?, ?, ?, ?, ?, ?, ?, ? FROM tenants WHERE id = ?`,
			next.Issuer, next.StreamID, next.TokenURL, next.ClientID, secret, boolInt(next.MatchEmail), next.UpdatedAt.Unix(), next.Revision, tenantID))
	})
	if err != nil {
		return SignalStream{}, err
	}
	return next, nil
}

// GetSignalStream returns the tenant's stream. ErrNotFound if it has none.
func (s *Store) GetSignalStream(ctx context.Context, tenantID string) (SignalStream, error) {
	return s.getSignalStream(ctx, s.db, tenantID)
}

func (s *Store) getSignalStream(ctx context.Context, db rowQuerier, tenantID string) (SignalStream, error) {
	return s.scanSignalStream(db.QueryRowContext(ctx, `SELECT `+signalStreamCols+` FROM tenant_signals WHERE tenant_id = ?`, tenantID))
}

// SignalTenants returns the IDs of the tenants with a stream, in order.
func (s *Store) SignalTenants(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tenant_id FROM tenant_signals ORDER BY tenant_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteSignalStream removes the tenant's stream; the received events stay until their
// retention ends. revision "" removes any, else only that one. ErrNotFound if nothing matches.
func (s *Store) DeleteSignalStream(ctx context.Context, tenantID, revision string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM tenant_signals WHERE tenant_id = ? AND (? = '' OR revision = ?)`, tenantID, revision, revision)
	return affected(res, err)
}

// SetSignalPoll stores the result of a poll at time at: errText is "" for a success. refused
// tokens add to the count, and the reason of the last one is kept. ErrNotFound if the stream
// is gone or was changed.
func (s *Store) SetSignalPoll(ctx context.Context, tenantID, revision string, at time.Time, errText string, refused int, reason string) error {
	ts := at.Unix()
	res, err := s.db.ExecContext(ctx, `UPDATE tenant_signals SET last_poll_at = ?, last_error = ?,
		last_success_at = CASE WHEN ? = '' THEN ? ELSE last_success_at END,
		refused = refused + ?,
		last_refused_at = CASE WHEN ? = '' THEN last_refused_at ELSE ? END,
		last_refused = CASE WHEN ? = '' THEN last_refused ELSE ? END
		WHERE tenant_id = ? AND revision = ?`,
		ts, errText, errText, ts, refused, reason, ts, reason, reason, tenantID, revision)
	return affected(res, err)
}

// Results of a received event.
const (
	SignalRecorded = "recorded" // about at least one user of the tenant; nothing else is done yet
	SignalNoUser   = "no-user"  // its subject matches no user
	SignalIgnored  = "ignored"  // not an event type that OpenSASE uses
)

// SignalEvent is a received security event.
type SignalEvent struct {
	ID         int64 // set by the store
	TenantID   string
	Issuer     string
	JTI        string
	Type       string
	Detail     string
	Result     string // set by the store, unless it is SignalIgnored
	EventAt    time.Time
	ReceivedAt time.Time
	Users      []User // set by the store
}

// SignalSubject names the user of an event: by identity, or by email address.
type SignalSubject struct {
	Identity UserIdentity
	Email    string
}

// AddSignalEvent finds the users an event is about and stores it, in one transaction. It
// reports false, and changes nothing, if the event's JTI was stored before for the issuer.
// ErrNotFound if the stream is gone or has another revision.
func (s *Store) AddSignalEvent(ctx context.Context, revision string, ev SignalEvent, subj SignalSubject) (added bool, err error) {
	err = s.tx(ctx, func(tx *txh) error {
		var matchEmail int64
		err := tx.QueryRowContext(ctx, `SELECT match_email FROM tenant_signals WHERE tenant_id = ? AND revision = ?`, ev.TenantID, revision).Scan(&matchEmail)
		if err != nil {
			return err
		}
		var users []string
		if ev.Result != SignalIgnored {
			if users, err = signalUsers(ctx, tx, ev.TenantID, subj, matchEmail != 0); err != nil {
				return err
			}
			ev.Result = SignalRecorded
			if len(users) == 0 {
				ev.Result = SignalNoUser
			}
		}
		var id int64
		err = tx.QueryRowContext(ctx, `INSERT INTO signal_events(tenant_id, issuer, jti, type, detail, result, event_at, received_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(tenant_id, issuer, jti) DO NOTHING RETURNING id`,
			ev.TenantID, ev.Issuer, ev.JTI, ev.Type, ev.Detail, ev.Result, ev.EventAt.Unix(), ev.ReceivedAt.Unix()).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil // seen before
		}
		if err != nil {
			return err
		}
		for _, u := range users {
			if _, err := tx.ExecContext(ctx, `INSERT INTO signal_event_users(event_id, user_id) VALUES (?, ?)`, id, u); err != nil {
				return err
			}
		}
		added = true
		return nil
	})
	if err != nil {
		return false, mapErr(err)
	}
	return added, nil
}

// signalUsers returns the IDs of the users of the tenant that subj names. Local users never
// match. Several users can have one identity, if their email address changed at the provider.
// An email address must match exactly one user, and only counts if the tenant allows it.
func signalUsers(ctx context.Context, tx *txh, tenantID string, subj SignalSubject, matchEmail bool) ([]string, error) {
	const notLocal = ` AND NOT EXISTS (SELECT 1 FROM local_accounts l WHERE l.user_id = u.id) ORDER BY u.id`
	var rows *sql.Rows
	var err error
	byEmail := false
	switch {
	case subj.Identity.Issuer != "" && subj.Identity.Subject != "":
		rows, err = tx.QueryContext(ctx, `SELECT u.id FROM users u JOIN user_idp i ON i.user_id = u.id
			WHERE u.tenant_id = ? AND i.tenant_id = ? AND i.issuer = ? AND i.subject = ?`+notLocal,
			tenantID, tenantID, subj.Identity.Issuer, subj.Identity.Subject)
	case subj.Email != "" && matchEmail:
		byEmail = true
		rows, err = tx.QueryContext(ctx, `SELECT u.id FROM users u WHERE u.tenant_id = ? AND lower(u.email) = lower(?)`+notLocal, tenantID, subj.Email)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	if byEmail && len(out) != 1 {
		out = nil
	}
	return out, rows.Err()
}

// CountSignalEvents returns how many events of the tenant are stored.
func (s *Store) CountSignalEvents(ctx context.Context, tenantID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM signal_events WHERE tenant_id = ?`, tenantID).Scan(&n)
	return n, err
}

// ListSignalEvents returns up to limit events of the tenant, the last received first. before
// is the ID after which to continue, 0 for the start. userID "" means every user.
func (s *Store) ListSignalEvents(ctx context.Context, tenantID, userID string, before int64, limit int) ([]SignalEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, tenant_id, issuer, jti, type, detail, result, event_at, received_at FROM signal_events
		WHERE tenant_id = ? AND (? = 0 OR id < ?)
			AND (? = '' OR EXISTS (SELECT 1 FROM signal_event_users eu WHERE eu.event_id = signal_events.id AND eu.user_id = ?))
		ORDER BY id DESC LIMIT ?`, tenantID, before, before, userID, userID, limit)
	if err != nil {
		return nil, err
	}
	out := []SignalEvent{}
	byID := map[int64]int{}
	var ids []any
	for rows.Next() {
		var e SignalEvent
		var at, received int64
		if err := rows.Scan(&e.ID, &e.TenantID, &e.Issuer, &e.JTI, &e.Type, &e.Detail, &e.Result, &at, &received); err != nil {
			_ = rows.Close()
			return nil, err
		}
		e.EventAt, e.ReceivedAt = time.Unix(at, 0).UTC(), time.Unix(received, 0).UTC()
		byID[e.ID] = len(out)
		ids = append(ids, e.ID)
		out = append(out, e)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil || len(out) == 0 {
		return out, err
	}
	urows, err := s.db.QueryContext(ctx, `SELECT eu.event_id, u.id, u.tenant_id, u.email, u.name FROM signal_event_users eu JOIN users u ON u.id = eu.user_id
		WHERE eu.event_id IN (?`+strings.Repeat(", ?", len(ids)-1)+`) ORDER BY eu.event_id, u.id`, ids...) //nolint:gosec // G202: only placeholders are added
	if err != nil {
		return nil, err
	}
	defer func() { _ = urows.Close() }()
	for urows.Next() {
		var id int64
		var u User
		if err := urows.Scan(&id, &u.ID, &u.TenantID, &u.Email, &u.Name); err != nil {
			return nil, err
		}
		e := &out[byID[id]]
		e.Users = append(e.Users, u)
	}
	return out, urows.Err()
}

// DeleteSignalEventsBefore deletes the events received before t, and with them the memory of
// their token IDs, and returns how many.
func (s *Store) DeleteSignalEventsBefore(ctx context.Context, t time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM signal_events WHERE received_at < ?`, t.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
