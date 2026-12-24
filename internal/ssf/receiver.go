package ssf

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/oidc"
)

const (
	deliveryPoll = "urn:ietf:rfc:8936"
	scopeRead    = "ssf.read"

	maxDoc    = 1 << 20
	maxEvents = 50              // per poll
	maxPoll   = 4 << 20         // room for maxEvents tokens of the largest size
	minToken  = 1 * time.Minute // for an access token whose lifetime is not given
)

// Config is a stream at an identity provider.
type Config struct {
	Issuer string
	// StreamID can be empty if the client has only one stream with poll delivery.
	StreamID string
	// TokenURL is where the access token comes from. Empty: the issuer is also an OpenID
	// provider, and its discovery document has it.
	TokenURL               string
	ClientID, ClientSecret string
	// HTTP makes every request; it decides which addresses are allowed.
	HTTP *http.Client
	Now  func() time.Time
}

// Error is a failed request to the identity provider.
type Error struct {
	Op     string // which request, such as "access token"
	Status int    // the HTTP status, if that is what is wrong
	Msg    string // what is wrong with the answer; it quotes nothing from it
	Err    error  // else a network error, which can name addresses
}

func (e *Error) Error() string {
	switch {
	case e.Status != 0:
		return fmt.Sprintf("%s: HTTP %d", e.Op, e.Status)
	case e.Msg != "":
		return e.Op + ": " + e.Msg
	}
	return e.Op + ": " + e.Err.Error()
}

func (e *Error) Unwrap() error { return e.Err }

type stream struct {
	Issuer   string
	Audience []string
	pollURL  string
}

// Receiver polls one stream. It is not safe for concurrent use.
type Receiver struct {
	cfg      Config
	hc       *http.Client
	tokenURL string
	stream   stream
	keys     *oidc.KeySet

	token        string
	tokenExpires time.Time
}

// Connect reads the transmitter's metadata and the stream's configuration. The stream must
// already exist: this package never creates or changes one.
func Connect(ctx context.Context, cfg Config) (*Receiver, error) {
	hc := *cfg.HTTP
	// The requests carry the client secret and the access token: they go only where configured.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	r := &Receiver{cfg: cfg, hc: &hc, tokenURL: cfg.TokenURL}

	meta, err := r.metadata(ctx)
	if err != nil {
		return nil, err
	}
	if r.keys, err = oidc.NewKeySet(r.hc, meta.JWKSURI); err != nil {
		return nil, &Error{Op: "transmitter metadata", Err: err}
	}
	if !oidc.AllowedEndpoint(meta.ConfigurationEndpoint) {
		return nil, &Error{Op: "transmitter metadata", Msg: "no usable configuration_endpoint"}
	}
	if r.tokenURL == "" {
		prov, err := oidc.Discover(ctx, r.hc, oidc.Config{Issuer: cfg.Issuer})
		if err != nil {
			return nil, &Error{Op: "token endpoint discovery", Err: err}
		}
		r.tokenURL = prov.TokenURL()
	}
	if !oidc.AllowedEndpoint(r.tokenURL) {
		return nil, &Error{Op: "access token", Msg: "the token address must be https"}
	}
	if err := r.readStream(ctx, meta.ConfigurationEndpoint); err != nil {
		return nil, err
	}
	return r, nil
}

type metadata struct {
	Issuer                string `json:"issuer"`
	JWKSURI               string `json:"jwks_uri"`
	ConfigurationEndpoint string `json:"configuration_endpoint"`
}

// metadata reads the transmitter's metadata from the address in the specification, else from
// the one that identity providers below a path use, like OpenID discovery.
func (r *Receiver) metadata(ctx context.Context) (metadata, error) {
	const op, name = "transmitter metadata", "/.well-known/ssf-configuration"
	u, err := url.Parse(r.cfg.Issuer)
	if err != nil {
		return metadata{}, &Error{Op: op, Msg: "the issuer is not a valid address"}
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	origin := u.Scheme + "://" + u.Host
	addrs := []string{origin + name + path}
	if path != "" {
		addrs = append(addrs, origin+path+name)
	}
	for _, a := range addrs {
		var m metadata
		if err = r.get(ctx, op, a, "", &m); err != nil {
			var he *Error
			if errors.As(err, &he) && he.Status == http.StatusNotFound {
				continue
			}
			return metadata{}, err
		}
		if m.Issuer != r.cfg.Issuer {
			return metadata{}, &Error{Op: op, Msg: "the document names another issuer"}
		}
		return m, nil
	}
	return metadata{}, err
}

func (r *Receiver) readStream(ctx context.Context, endpoint string) error {
	const op = "stream configuration"
	bad := func(msg string) error { return &Error{Op: op, Msg: msg} }
	type streamDoc struct {
		ID       string         `json:"stream_id"`
		Issuer   string         `json:"iss"`
		Audience jsontext.Value `json:"aud"`
		Delivery struct {
			Method   string `json:"method"`
			Endpoint string `json:"endpoint_url"`
		} `json:"delivery"`
	}
	if r.cfg.StreamID != "" {
		u, err := url.Parse(endpoint)
		if err != nil {
			return bad("no usable configuration_endpoint")
		}
		q := u.Query()
		q.Set("stream_id", r.cfg.StreamID)
		u.RawQuery = q.Encode()
		endpoint = u.String()
	}
	tok, err := r.accessToken(ctx)
	if err != nil {
		return err
	}
	var raw jsontext.Value
	if err := r.get(ctx, op, endpoint, tok, &raw); err != nil {
		return err
	}
	var docs []streamDoc
	if raw.Kind() == '[' {
		err = json.Unmarshal(raw, &docs)
	} else {
		docs = make([]streamDoc, 1)
		err = json.Unmarshal(raw, &docs[0])
	}
	if err != nil {
		return bad("the answer is not valid")
	}
	docs = slices.DeleteFunc(docs, func(d streamDoc) bool {
		return d.Delivery.Method != deliveryPoll || r.cfg.StreamID != "" && d.ID != r.cfg.StreamID
	})
	switch {
	case len(docs) == 0:
		return bad("there is no such stream with poll delivery (RFC 8936)")
	case len(docs) > 1:
		return bad("there are several streams with poll delivery; set the stream ID")
	}
	d := docs[0]
	aud, ok := stringOrList(d.Audience)
	if !ok || len(aud) == 0 {
		return bad("the stream has no audience")
	}
	if d.Issuer != r.cfg.Issuer {
		return bad("the stream has another issuer")
	}
	if !oidc.AllowedEndpoint(d.Delivery.Endpoint) {
		return bad("the poll address must be https")
	}
	r.stream = stream{Issuer: d.Issuer, Audience: aud, pollURL: d.Delivery.Endpoint}
	return nil
}

// accessToken returns an access token of the client credentials grant.
func (r *Receiver) accessToken(ctx context.Context) (string, error) {
	const op = "access token"
	if r.token != "" && r.cfg.Now().Before(r.tokenExpires) {
		return r.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {scopeRead}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", &Error{Op: op, Msg: "the token address is not valid"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(r.cfg.ClientID), url.QueryEscape(r.cfg.ClientSecret)) // RFC 6749, section 2.3.1
	var out struct {
		Token     string  `json:"access_token"`
		Type      string  `json:"token_type"`
		ExpiresIn float64 `json:"expires_in"`
	}
	if err := r.do(req, op, maxDoc, &out); err != nil {
		return "", err
	}
	if out.Token == "" || !strings.EqualFold(out.Type, "Bearer") {
		return "", &Error{Op: op, Msg: "the answer has no bearer token"}
	}
	life := minToken
	if out.ExpiresIn > 0 && out.ExpiresIn < 24*3600 {
		life = time.Duration(out.ExpiresIn) * time.Second
	}
	r.token, r.tokenExpires = out.Token, r.cfg.Now().Add(life-min(life/2, 30*time.Second))
	return r.token, nil
}

// Answer says what became of the tokens of earlier polls.
type Answer struct {
	Ack    []string            // stored: the transmitter can forget them
	Refuse map[string]*Refusal // refused, by token ID
}

// Empty reports whether there is nothing to say.
func (a Answer) Empty() bool { return len(a.Ack) == 0 && len(a.Refuse) == 0 }

// Batch is the result of one poll.
type Batch struct {
	Events  []Event
	Refused map[string]*Refusal // by token ID
	More    bool                // the transmitter has more events now
}

// Poll delivers ans and returns the next events. If it fails, ans may not have arrived: send it
// again. Nothing is acknowledged by Poll itself, so events come again until ans names them.
func (r *Receiver) Poll(ctx context.Context, ans Answer) (Batch, error) {
	const op = "poll"
	tok, err := r.accessToken(ctx)
	if err != nil {
		return Batch{}, err
	}
	body, err := json.Marshal(struct {
		MaxEvents         int                 `json:"maxEvents"`
		ReturnImmediately bool                `json:"returnImmediately"`
		Ack               []string            `json:"ack,omitempty"`
		SetErrs           map[string]*Refusal `json:"setErrs,omitempty"`
	}{maxEvents, true, ans.Ack, ans.Refuse})
	if err != nil {
		return Batch{}, &Error{Op: op, Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.stream.pollURL, strings.NewReader(string(body)))
	if err != nil {
		return Batch{}, &Error{Op: op, Msg: "the poll address is not valid"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	if len(ans.Refuse) > 0 {
		req.Header.Set("Content-Language", "en")
	}
	var out struct {
		Sets map[string]string `json:"sets"`
		More bool              `json:"moreAvailable"`
	}
	if err := r.do(req, op, maxPoll, &out); err != nil {
		return Batch{}, err
	}
	b := Batch{Refused: map[string]*Refusal{}, More: out.More}
	for id, raw := range out.Sets {
		ev, err := checkToken(ctx, r.keys, r.stream, id, raw, r.cfg.Now())
		var ref *Refusal
		switch {
		case errors.As(err, &ref):
			b.Refused[id] = ref
		case err != nil:
			return Batch{}, err
		default:
			b.Events = append(b.Events, ev)
		}
	}
	slices.SortFunc(b.Events, func(x, y Event) int { return x.At.Compare(y.At) })
	return b, nil
}

func (r *Receiver) get(ctx context.Context, op, addr, token string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil {
		return &Error{Op: op, Msg: "the address is not valid"}
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return r.do(req, op, maxDoc, v)
}

func (r *Receiver) do(req *http.Request, op string, limit int64, v any) error {
	req.Header.Set("Accept", "application/json")
	resp, err := r.hc.Do(req)
	if err != nil {
		return &Error{Op: op, Err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return &Error{Op: op, Status: resp.StatusCode}
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return &Error{Op: op, Msg: "the answer is not JSON"}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return &Error{Op: op, Err: err}
	}
	if int64(len(body)) > limit {
		return &Error{Op: op, Msg: "the answer is too large"}
	}
	if err := json.Unmarshal(body, v); err != nil {
		return &Error{Op: op, Msg: "the answer is not valid"} // not err: it can quote the answer
	}
	return nil
}
