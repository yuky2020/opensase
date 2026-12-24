// Package ssf is a Receiver of the OpenID Shared Signals Framework (ADR-0066): it polls an
// identity provider for security events (RFC 8936) and checks them. What an event means for a
// user is the caller's part.
package ssf

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/oidc"
)

const (
	// MaxAge is how old an event token can be. A caller must remember the IDs of the events it
	// acted on for longer than this, or an old token could act twice.
	MaxAge = 7 * 24 * time.Hour
	// maxSkew is how far in the future an event can be: a refused event does not come again, so
	// a clock that is a little off must not lose events.
	maxSkew = 5 * time.Minute

	maxIDLen = 256
	setType  = "secevent+jwt"
	caepType = "https://schemas.openid.net/secevent/caep/event-type/"
	ssfType  = "https://schemas.openid.net/secevent/ssf/event-type/"
)

// Error codes for refused tokens (RFC 8935, section 2.4).
const (
	CodeInvalidRequest  = "invalid_request"
	CodeInvalidKey      = "invalid_key"
	CodeInvalidIssuer   = "invalid_issuer"
	CodeInvalidAudience = "invalid_audience"
)

// Refusal is why an event token was refused. The transmitter gets it as it is, so it never
// holds anything from the token.
type Refusal struct {
	Code        string `json:"err"`
	Description string `json:"description"`
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Description }

func refuse(code, desc string) error { return &Refusal{Code: code, Description: desc} }

// Event is a checked security event.
type Event struct {
	ID string // the token's jti, unique for the issuer
	// Type is the short name of an event that OpenSASE knows, such as "session-revoked", else "".
	Type string
	// Detail is the value that tells events of one type apart, such as "revoke" for a credential
	// change. It is "" if there is none or it is not a value the specification lists.
	Detail string
	// At is when the event happened: event_timestamp, else the time the token was issued.
	At      time.Time
	Subject Subject
}

// Subject is the user an event is about: issuer and subject, or an email address, or neither
// if the event names its subject in another way.
type Subject struct {
	Issuer, Subject, Email string
}

// eventDetails maps each known event to the field that tells its kinds apart and that field's
// values. Everything else in an event is the transmitter's free text and is not kept.
var eventDetails = map[string]struct {
	name, field string
	values      []string
}{
	caepType + "session-revoked":   {name: "session-revoked"},
	caepType + "credential-change": {"credential-change", "change_type", []string{"create", "revoke", "update", "delete"}},
	caepType + "device-compliance-change": {
		"device-compliance-change", "current_status", []string{"compliant", "not-compliant"},
	},
	caepType + "risk-level-change": {"risk-level-change", "current_level", []string{"LOW", "MEDIUM", "HIGH"}},
	ssfType + "verification":       {name: "verification"},
	ssfType + "stream-updated":     {"stream-updated", "status", []string{"enabled", "paused", "disabled"}},
}

type claims struct {
	Issuer   string                    `json:"iss"`
	Audience jsontext.Value            `json:"aud"`
	IssuedAt *float64                  `json:"iat"`
	ID       string                    `json:"jti"`
	Subject  jsontext.Value            `json:"sub_id"`
	Events   map[string]jsontext.Value `json:"events"`
}

// checkToken verifies one event token of a stream. A *Refusal means that the token is bad and
// can be reported; any other error means that it could not be checked now. id is the name the
// transmitter gave the token in its answer.
func checkToken(ctx context.Context, keys *oidc.KeySet, st stream, id, raw string, now time.Time) (Event, error) {
	payload, err := keys.VerifyRS256(ctx, raw, setType)
	switch {
	case errors.Is(err, oidc.ErrKeysUnavailable):
		return Event{}, &Error{Op: "signing keys", Err: err}
	case errors.Is(err, oidc.ErrUnknownKey):
		return Event{}, refuse(CodeInvalidKey, "the signing key is not in the issuer's key set")
	case err != nil:
		return Event{}, refuse(CodeInvalidRequest, err.Error())
	}
	// v2 refuses duplicate names and invalid UTF-8, so nobody can read the token differently.
	var c claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return Event{}, refuse(CodeInvalidRequest, "the claims are not valid")
	}
	if c.Issuer != st.Issuer {
		return Event{}, refuse(CodeInvalidIssuer, "the issuer is not the one of the stream")
	}
	aud, ok := stringOrList(c.Audience)
	if !ok || len(aud) == 0 || slices.ContainsFunc(aud, func(a string) bool { return !slices.Contains(st.Audience, a) }) {
		return Event{}, refuse(CodeInvalidAudience, "the audience is not the one of the stream")
	}
	if c.ID == "" || len(c.ID) > maxIDLen || c.ID != id {
		return Event{}, refuse(CodeInvalidRequest, "the token ID is missing, too long or not the one announced")
	}
	iat, ok := numericDate(c.IssuedAt)
	switch {
	case !ok:
		return Event{}, refuse(CodeInvalidRequest, "the issue time is missing or not valid")
	case iat.After(now.Add(maxSkew)):
		return Event{}, refuse(CodeInvalidRequest, "the issue time is in the future")
	case iat.Before(now.Add(-MaxAge)):
		return Event{}, refuse(CodeInvalidRequest, "the token is too old")
	}
	if len(c.Events) != 1 {
		return Event{}, refuse(CodeInvalidRequest, "the token must carry exactly one event")
	}
	ev := Event{ID: c.ID, At: iat, Subject: parseSubject(c.Subject)}
	for uri, body := range c.Events {
		var fields map[string]jsontext.Value
		if err := json.Unmarshal(body, &fields); err != nil {
			return Event{}, refuse(CodeInvalidRequest, "the event is not an object")
		}
		if v, ok := fields["event_timestamp"]; ok {
			var f float64
			at, valid := time.Time{}, json.Unmarshal(v, &f) == nil
			if valid {
				at, valid = numericDate(&f)
			}
			if !valid || at.After(now.Add(maxSkew)) {
				return Event{}, refuse(CodeInvalidRequest, "the event time is not valid or in the future")
			}
			ev.At = at
		}
		if d, ok := eventDetails[uri]; ok {
			ev.Type = d.name
			var v string
			if json.Unmarshal(fields[d.field], &v) == nil && slices.Contains(d.values, v) {
				ev.Detail = strings.ToLower(v)
			}
		}
	}
	return ev, nil
}

// parseSubject reads the formats that name a user (RFC 9493): iss_sub, email, and the user
// member of a complex subject. Others give an empty Subject.
func parseSubject(raw jsontext.Value) Subject {
	type simple struct {
		Format  string `json:"format"`
		Issuer  string `json:"iss"`
		Subject string `json:"sub"`
		Email   string `json:"email"`
	}
	var s struct {
		simple
		User simple `json:"user"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil {
		return Subject{}
	}
	id := s.simple
	if id.Format == "complex" {
		id = s.User
	}
	switch {
	case id.Format == "iss_sub" && id.Issuer != "" && id.Subject != "":
		return Subject{Issuer: id.Issuer, Subject: id.Subject}
	case id.Format == "email" && id.Email != "":
		return Subject{Email: id.Email}
	}
	return Subject{}
}

func stringOrList(raw jsontext.Value) ([]string, bool) {
	var one string
	if len(raw) > 0 && json.Unmarshal(raw, &one) == nil {
		return []string{one}, one != ""
	}
	var list []string
	if len(raw) == 0 || json.Unmarshal(raw, &list) != nil {
		return nil, false
	}
	return list, !slices.Contains(list, "")
}

func numericDate(f *float64) (time.Time, bool) {
	if f == nil || *f <= 0 || *f > math.MaxInt32*64 {
		return time.Time{}, false
	}
	return time.Unix(int64(*f), 0).UTC(), true
}
