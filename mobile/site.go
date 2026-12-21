package mobile

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/yuky2020/opensase/pkg/api"
)

// Branch sites and the active/standby connector pair (ADR-0041). These methods are Go-only:
// their parameter types (func, context.Context) keep them out of the gomobile binding, so
// the contract in api.go is unchanged. cmd/opensase-client uses them in gateway mode.

// SetEnrollRequestHook sets a function that edits the enrolment request just before Enroll
// sends it, e.g. to set api.EnrollRequest.Site. nil clears it. Go-only.
func (e *Engine) SetEnrollRequestHook(fn func(*api.EnrollRequest)) {
	if fn == nil {
		e.enrollHook.Store(nil)
		return
	}
	e.enrollHook.Store(&fn)
}

// ClaimSiteActive tells the Control Plane that this Branch Connector became the VRRP master
// of site (ID or name) and must hold the site's routes (POST /v1/site/active, mTLS). It
// sends mappings when the connector translates LAN subnets with -gateway-map (ADR-0051);
// the Control Plane refuses the claim with 409 when they differ from the site's. It
// returns the site's state after the claim. When the Control Plane kept another connector
// active (anti-flap window), it returns that state with an error. An error from a non-2xx
// answer implements HTTPStatus() int. Go-only.
func (e *Engine) ClaimSiteActive(ctx context.Context, site string, mappings ...api.SiteMapping) (api.SiteActiveResponse, error) {
	id := e.en.Load()
	if id == nil {
		return api.SiteActiveResponse{}, errors.New("mobile: not enrolled")
	}
	site = strings.TrimSpace(site)
	if site == "" {
		return api.SiteActiveResponse{}, errors.New("mobile: claim site: site is required")
	}
	var resp api.SiteActiveResponse
	if _, err := doJSON(ctx, id.cp, http.MethodPost, joinURL(id.resp.ControlURL, "/v1/site/active"), nil,
		&api.SiteActiveRequest{SiteID: site, Mappings: mappings}, &resp); err != nil {
		return api.SiteActiveResponse{}, fmt.Errorf("mobile: claim site: %w", err)
	}
	if resp.Active != id.resp.DeviceID {
		return resp, fmt.Errorf("mobile: claim site: refused, the active connector is still %q", resp.Active)
	}
	return resp, nil
}

// HTTPStatus returns the status code of the non-2xx answer, so callers outside the package
// can tell permanent (4xx) from temporary failures with errors.As.
func (e *httpError) HTTPStatus() int { return e.Status }

// SetEdgeTap sets a function that sees every packet arriving from the Edge before the
// firewall and the operating system do, and returns true to consume it. Packets of direct
// links never reach it. It applies to the next StartDevice. Go-only (ADR-0060, site exits).
func (e *Engine) SetEdgeTap(fn func(pkt []byte) bool) {
	if fn == nil {
		e.edgeTap.Store(nil)
		return
	}
	e.edgeTap.Store(&fn)
}

// SendToEdge sends pkt, an IP packet from this device's tunnel address, straight to the Edge.
// It needs SetEdgeTap, never blocks and returns false when the packet is dropped. The caller
// must not change pkt afterwards. Go-only.
func (e *Engine) SendToEdge(pkt []byte) bool {
	rs := e.running.Load()
	return rs != nil && rs.edgeInject != nil && rs.edgeInject.Send(pkt)
}

// SiteEgress returns the ID of the site whose internet line the signed policy tells this
// connector to open to forwarding rules, "" for none (ADR-0060). Go-only.
func (e *Engine) SiteEgress() string {
	e.snapMu.RLock()
	defer e.snapMu.RUnlock()
	if e.compiled == nil {
		return ""
	}
	return e.compiled.SiteEgress()
}
