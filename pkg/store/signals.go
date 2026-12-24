package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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
	// ReactSession and ReactCredential require a new sign-in after a revoked session, and after
	// a revoked or deleted credential. Without them events are only recorded.
	ReactSession, ReactCredential bool
	UpdatedAt                     time.Time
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
	// PausedAt is when the safety brake stopped the reactions; zero if it did not.
	PausedAt time.Time
}

// reacts reports whether the event requires a new sign-in.
func (c SignalStream) reacts(ev SignalEvent) bool {
	switch ev.Type {
	case "session-revoked":
		return c.ReactSession
	case "credential-change":
		return c.ReactCredential && (ev.Detail == "revoke" || ev.Detail == "delete")
	}
	return false
}

const signalStreamCols = `tenant_id, issuer, stream_id, token_url, client_id, client_secret, match_email, updated_at, revision, last_poll_at, last_success_at, last_error, refused, last_refused_at, last_refused, react_session, react_credential, paused_at` //nolint:gosec // G101: column list, not a credential

func (s *Store) scanSignalStream(sc interface{ Scan(...any) error }) (SignalStream, error) {
	var c SignalStream
	var match, updated, poll, success, refused, session, credential, paused int64
	err := sc.Scan(&c.TenantID, &c.Issuer, &c.StreamID, &c.TokenURL, &c.ClientID, &c.ClientSecret, &match, &updated,
		&c.Revision, &poll, &success, &c.Status.LastError, &c.Status.Refused, &refused, &c.Status.LastRefused,
		&session, &credential, &paused)
	if err != nil {
		return SignalStream{}, mapErr(err)
	}
	c.MatchEmail, c.ReactSession, c.ReactCredential = match != 0, session != 0, credential != 0
	c.Status.PausedAt = timeOrZero(paused)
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
// stores the result with an empty status, in one transaction. This also ends a pause of the
// safety brake; the events held back stay without a reaction. If the new settings have no
// reactions, devices that wait for a sign-in are released. An error from update aborts the write
// and is returned unchanged. ErrNotFound if the tenant does not exist.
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
		if !next.ReactSession && !next.ReactCredential {
			if err := releaseSignIns(ctx, tx, tenantID); err != nil {
				return err
			}
		}
		return affected(tx.ExecContext(ctx, `INSERT INTO tenant_signals(tenant_id, issuer, stream_id, token_url, client_id, client_secret, match_email, updated_at, revision,
				react_session, react_credential, brake_after)
			SELECT id, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(id), 0) FROM signal_events) FROM tenants WHERE id = ?`,
			next.Issuer, next.StreamID, next.TokenURL, next.ClientID, secret, boolInt(next.MatchEmail), next.UpdatedAt.Unix(), next.Revision,
			boolInt(next.ReactSession), boolInt(next.ReactCredential), tenantID))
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
// retention ends. Devices that wait for a sign-in are released. revision "" removes any, else
// only that one. ErrNotFound if nothing matches.
func (s *Store) DeleteSignalStream(ctx context.Context, tenantID, revision string) error {
	return s.tx(ctx, func(tx *txh) error {
		if err := affected(tx.ExecContext(ctx, `DELETE FROM tenant_signals WHERE tenant_id = ? AND (? = '' OR revision = ?)`, tenantID, revision, revision)); err != nil {
			return err
		}
		return releaseSignIns(ctx, tx, tenantID)
	})
}

// releaseSignIns ends the required sign-in of the tenant's devices.
func releaseSignIns(ctx context.Context, tx *txh, tenantID string) error {
	_, err := tx.ExecContext(ctx, `UPDATE devices SET signin_since = 0, signin_pending = 1 WHERE tenant_id = ? AND signin_since > 0`, tenantID)
	return err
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
	SignalRecorded = "recorded"         // about at least one user of the tenant; access did not change
	SignalSignIn   = "sign-in-required" // at least one device needs a new sign-in
	SignalHeld     = "held"             // it would have, but the safety brake is on
	SignalNoUser   = "no-user"          // its subject matches no user
	SignalIgnored  = "ignored"          // not an event type that OpenSASE uses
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

// The safety brake (ADR-0066): reactions stop before they reach more than brakePercent of the
// tenant's active users within brakeWindow, counted from brakeMinUsers users.
const (
	brakeWindow   = time.Hour
	brakePercent  = 20
	brakeMinUsers = 5
)

// SignalOutcome is what AddSignalEvent did.
type SignalOutcome struct {
	Added  bool   // false: the event was stored before, and nothing changed
	Result string // of the event, if Added
	Paused bool   // this event started the safety brake
}

// AddSignalEvent finds the users an event is about, stores it, and requires a new sign-in on
// their devices if the tenant wants that for this event. All of it, with the audit entries, is
// one transaction, so an event that is stored has had its effect. An event whose JTI was stored
// before for the issuer changes nothing. ErrNotFound if the stream is gone or has another
// revision.
//
// The devices that changed are in PendingSignIns until their snapshot is compiled.
func (s *Store) AddSignalEvent(ctx context.Context, revision string, ev SignalEvent, subj SignalSubject) (SignalOutcome, error) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	var out SignalOutcome
	var err error
	for range 5 { // another replica may append to the audit log at the same time
		err = s.tx(ctx, func(tx *txh) error {
			var err error
			out, err = s.addSignalEvent(ctx, tx, revision, ev, subj)
			return err
		})
		if !isUniqueViolation(err) {
			break
		}
	}
	if err != nil {
		return SignalOutcome{}, mapErr(err)
	}
	return out, nil
}

func (s *Store) addSignalEvent(ctx context.Context, tx *txh, revision string, ev SignalEvent, subj SignalSubject) (SignalOutcome, error) {
	var no SignalOutcome
	cfg, err := s.getSignalStream(ctx, tx, ev.TenantID)
	if err != nil {
		return no, err
	}
	if cfg.Revision != revision {
		return no, ErrNotFound
	}
	var users []string
	if ev.Result != SignalIgnored {
		if users, err = signalUsers(ctx, tx, ev.TenantID, subj, cfg.MatchEmail); err != nil {
			return no, err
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
		return no, nil // seen before
	}
	if err != nil {
		return no, err
	}
	for _, u := range users {
		if _, err := tx.ExecContext(ctx, `INSERT INTO signal_event_users(event_id, user_id) VALUES (?, ?)`, id, u); err != nil {
			return no, err
		}
	}
	out := SignalOutcome{Added: true, Result: ev.Result}
	if !cfg.reacts(ev) || len(users) == 0 {
		return out, nil
	}
	return requireSignIn(ctx, tx, cfg, ev, id, users)
}

// signInDevices selects the devices of a user on which an event requires a new sign-in. A
// sign-in later than the event wins. Site connectors and gateways are left out: nobody signs in
// there, and a whole network depends on them.
const signInDevices = ` tenant_id = ? AND user_id = ? AND revoked = 0 AND auth_at <= ? AND signin_since < ?
	AND NOT EXISTS (SELECT 1 FROM site_connectors c WHERE c.device_id = devices.id)
	AND NOT EXISTS (SELECT 1 FROM device_routes r WHERE r.device_id = devices.id)`

// requireSignIn is the reaction to the stored event id about users.
func requireSignIn(ctx context.Context, tx *txh, cfg SignalStream, ev SignalEvent, id int64, users []string) (SignalOutcome, error) {
	out := SignalOutcome{Added: true, Result: SignalRecorded}
	// An event dated in the future must not refuse the sign-ins until then.
	since := min(ev.EventAt.Unix(), ev.ReceivedAt.Unix())
	var hit []string
	for _, u := range users {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE`+signInDevices, ev.TenantID, u, since, since).Scan(&n); err != nil {
			return out, err
		}
		if n > 0 {
			hit = append(hit, u)
		}
	}
	if len(hit) == 0 {
		return out, nil
	}
	audit := func(method string, users ...string) error {
		return addAuditTx(ctx, tx, &AuditEntry{
			At: ev.ReceivedAt, Actor: "identity-provider", TenantID: ev.TenantID, Method: method, Status: 200,
			Path: fmt.Sprintf("event=%s users=%s issuer=%q jti=%q", ev.Type, strings.Join(users, ","), ev.Issuer, ev.JTI),
		})
	}
	out.Result = SignalSignIn
	if !cfg.Status.PausedAt.IsZero() {
		out.Result = SignalHeld
	} else {
		over, err := brakeReached(ctx, tx, ev, hit)
		if err != nil {
			return out, err
		}
		if over {
			out.Result, out.Paused = SignalHeld, true
			if _, err := tx.ExecContext(ctx, `UPDATE tenant_signals SET paused_at = ? WHERE tenant_id = ?`, ev.ReceivedAt.Unix(), ev.TenantID); err != nil {
				return out, err
			}
			if err := audit("signals.paused", hit...); err != nil {
				return out, err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE signal_events SET result = ? WHERE id = ?`, out.Result, id); err != nil {
		return out, err
	}
	if out.Result == SignalHeld {
		return out, nil
	}
	for _, u := range hit {
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET signin_since = ?, signin_pending = 1 WHERE`+signInDevices, since, ev.TenantID, u, since, since); err != nil {
			return out, err
		}
	}
	return out, audit("signals.sign-in-required", hit...)
}

// brakeReached reports whether a reaction for the users in hit goes over the limit of the
// safety brake.
func brakeReached(ctx context.Context, tx *txh, ev SignalEvent, hit []string) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT eu.user_id FROM signal_events e JOIN signal_event_users eu ON eu.event_id = e.id
		WHERE e.tenant_id = ? AND e.result = ? AND e.received_at > ?
			AND e.id > (SELECT brake_after FROM tenant_signals WHERE tenant_id = ?)`,
		ev.TenantID, SignalSignIn, ev.ReceivedAt.Add(-brakeWindow).Unix(), ev.TenantID)
	if err != nil {
		return false, err
	}
	seen := map[string]bool{}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			_ = rows.Close()
			return false, err
		}
		seen[u] = true
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return false, err
	}
	for _, u := range hit {
		seen[u] = true
	}
	if len(seen) < brakeMinUsers {
		return false, nil
	}
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE tenant_id = ? AND active = 1`, ev.TenantID).Scan(&active); err != nil {
		return false, err
	}
	return len(seen)*100 > active*brakePercent, nil
}

// PendingSignIns returns the devices whose required sign-in started or ended since their
// snapshot was compiled. tenantID "" means every tenant.
func (s *Store) PendingSignIns(ctx context.Context, tenantID string) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+deviceCols+` FROM devices WHERE signin_pending = 1 AND revoked = 0 AND (? = '' OR tenant_id = ?) ORDER BY tenant_id, id`, tenantID, tenantID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SignInCompiled takes d out of PendingSignIns, unless its state changed since d was read.
func (s *Store) SignInCompiled(ctx context.Context, d Device) error {
	_, err := s.db.ExecContext(ctx, `UPDATE devices SET signin_pending = 0 WHERE id = ? AND signin_since = ?`, d.ID, unixOrZero(d.SignInSince))
	return err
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
