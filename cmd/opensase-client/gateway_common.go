package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// Portable parts of the Workload Gateway options (used by main.go on every platform).

// validateGeneveCIDRs ensures every prefix in gnvCIDRs is contained in at least one gwCIDRs prefix.
func validateGeneveCIDRs(gwCIDRs, gnvCIDRs []netip.Prefix) error {
	for _, gnv := range gnvCIDRs {
		contained := false
		for _, gw := range gwCIDRs {
			if prefixContains(gw, gnv) {
				contained = true
				break
			}
		}
		if !contained {
			return fmt.Errorf("-geneve-cidrs prefix %s is not within -gateway prefixes", gnv)
		}
	}
	return nil
}

// startHealthServer runs an HTTP server for GET /healthz answering 200 "ok" while the tunnel
// is up and 503 otherwise, and GET /uplinks returning multi-WAN status JSON when uplinks
// is non-nil (ADR-0052).
func startHealthServer(ctx context.Context, addr string, isTunnelUp func() bool, uplinks func() uplinkStatus, log *slog.Logger) (*http.Server, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if isTunnelUp() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("tunnel down\n"))
		}
	})
	if uplinks != nil {
		mux.HandleFunc("/uplinks", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			b, err := json.Marshal(uplinks())
			if err != nil {
				http.Error(w, "encode uplink status", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(append(b, '\n'))
			}
		})
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("health server listen %s: %w", addr, err)
	}
	srv.Addr = ln.Addr().String()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("health server failed", "err", err)
		}
	}()

	go func() {
		<-ctx.Done()
		// ctx is done here: shut down on a fresh bounded context.
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	return srv, nil
}

// prefixContains reports whether parent contains child.
func prefixContains(parent, child netip.Prefix) bool {
	return parent.IsValid() && child.IsValid() &&
		parent.Addr().Is4() == child.Addr().Is4() &&
		parent.Bits() <= child.Bits() &&
		parent.Contains(child.Addr())
}

// splitGatewayCIDRs partitions cidrs into IPv4 and IPv6 prefixes, preserving order.
func splitGatewayCIDRs(cidrs []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, c := range cidrs {
		if c.Addr().Is4() {
			v4 = append(v4, c)
		} else if c.Addr().Is6() && !c.Addr().Is4In6() {
			v6 = append(v6, c)
		}
	}
	return v4, v6
}
