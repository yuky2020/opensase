package mobile

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/yuky2020/opensase/internal/certreturn"
	"github.com/yuky2020/opensase/pkg/api"
)

func refuseWith(reason string) func(api.DeviceReturnRequest) *api.ReturnRefused {
	return func(api.DeviceReturnRequest) *api.ReturnRefused {
		return &api.ReturnRefused{Error: "no", Reason: reason}
	}
}

func accept(api.DeviceReturnRequest) *api.ReturnRefused { return nil }

func (fc *fakeCloud) returnCount() int {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return fc.returns
}

// A device within the window connects as if nothing had happened, with the current policy.
func TestReturnOnConnect(t *testing.T) {
	fc := newFakeCloud(t)
	e, _ := enrolled(t, fc)
	expireCert(t, fc, e)
	fc.allowReturns(accept)
	if st := status(t, e); st.State == StateError {
		t.Fatalf("an error before the first attempt: %+v", st)
	}
	fc.mu.Lock()
	fc.snap.Version = 9
	fc.mu.Unlock()

	if _, err := e.TunnelConfig(); err != nil {
		t.Fatal(err)
	}
	if certExpired(e.en.Load().enrollment, time.Now()) || fc.returnCount() != 1 {
		t.Fatalf("%d returns", fc.returnCount())
	}
	if v := e.currentVersion(); v != 9 {
		t.Fatalf("policy version %d after the return", v)
	}
	if err := e.StartDevice(tuntest.NewChannelTUN().TUN(), "wifi"); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if st := status(t, e); st.State != StateConnected || st.NeedsSignIn {
		t.Fatalf("status %+v", st)
	}
}

// After a longer absence the user signs in, and the code from the browser completes the return.
func TestReturnAfterSignIn(t *testing.T) {
	fc := newFakeCloud(t)
	e, _ := enrolled(t, fc)
	expireCert(t, fc, e)
	fc.allowReturns(func(r api.DeviceReturnRequest) *api.ReturnRefused {
		if r.Code == "good" {
			return nil
		}
		return &api.ReturnRefused{Error: "sign in", Reason: api.ReturnNeedsSignIn}
	})
	if _, err := e.TunnelConfig(); !errors.Is(err, certreturn.ErrSignIn) {
		t.Fatalf("TunnelConfig: %v", err)
	}
	if st := status(t, e); st.State != StateError || !st.NeedsSignIn || strings.Contains(st.Error, "enroll") {
		t.Fatalf("status %+v", st)
	}
	u, err := e.StartReauth("opensase://reauth")
	if err != nil || !strings.HasSuffix(u, "?id=return") {
		t.Fatalf("StartReauth: %q %v", u, err)
	}
	if err := e.CompleteReauth(" "); err == nil {
		t.Fatal("empty code accepted")
	}
	if err := e.CompleteReauth("bad"); !errors.Is(err, certreturn.ErrSignIn) {
		t.Fatalf("bad code: %v", err)
	}
	if err := e.CompleteReauth("good"); err != nil {
		t.Fatal(err)
	}
	if st := status(t, e); st.State != StateStopped || st.NeedsSignIn || st.Error != "" {
		t.Fatalf("status after the return %+v", st)
	}
	n := fc.returnCount()
	if err := e.CompleteReauth("good"); err != nil || fc.returnCount() != n {
		t.Fatalf("second time: %v", err)
	}
	if _, err := e.TunnelConfig(); err != nil {
		t.Fatal(err)
	}
}

func TestReturnRefused(t *testing.T) {
	for reason, want := range map[string]error{
		api.ReturnNeedsReadmission: certreturn.ErrReadmit,
		api.ReturnSuperseded:       errCertExpired,
		api.ReturnRevoked:          errCertExpired,
	} {
		t.Run(reason, func(t *testing.T) {
			fc := newFakeCloud(t)
			e, _ := enrolled(t, fc)
			expireCert(t, fc, e)
			old := e.en.Load().leaf()
			fc.allowReturns(refuseWith(reason))
			if err := e.RenewNow(context.Background()); !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
			if st := status(t, e); st.State != StateError || st.Error != want.Error() || st.NeedsSignIn {
				t.Fatalf("status %+v", st)
			}
			// The loops do not ask again at once; the user can.
			id := e.en.Load()
			if err := e.returnIfExpired(t.Context(), id, false); !errors.Is(err, want) || fc.returnCount() != 1 {
				t.Fatalf("%v, %d returns", err, fc.returnCount())
			}
			if err := e.returnIfExpired(t.Context(), id, true); !errors.Is(err, want) || fc.returnCount() != 2 {
				t.Fatalf("%v, %d returns", err, fc.returnCount())
			}
			if !id.leaf().Equal(old) {
				t.Fatal("a refusal changed the certificate")
			}
		})
	}
}

// A refusal that a new attempt can change is not kept.
func TestReturnTransientRefusal(t *testing.T) {
	fc := newFakeCloud(t)
	e, _ := enrolled(t, fc)
	expireCert(t, fc, e)
	fc.allowReturns(refuseWith(api.ReturnHardwareKey))
	err := e.RenewNow(context.Background())
	if err == nil || errors.Is(err, errCertExpired) || certreturn.NeedsSomebody(err) || e.en.Load().refusal.Load() != nil {
		t.Fatalf("%v", err)
	}
	fc.allowReturns(accept)
	if err := e.returnIfExpired(t.Context(), e.en.Load(), false); err != nil {
		t.Fatal(err)
	}
}

// A computer that slept with the tunnel up returns by itself when it needs a new session.
func TestReturnWhileRunning(t *testing.T) {
	fc := newFakeCloud(t)
	e, _ := enrolled(t, fc)
	fc.allowReturns(refuseWith(api.ReturnNeedsSignIn))
	if err := e.StartDevice(tuntest.NewChannelTUN().TUN(), "wifi"); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	expireCert(t, fc, e)
	rs := e.running.Load()
	if err := e.resetSession(rs, ""); !errors.Is(err, certreturn.ErrSignIn) {
		t.Fatalf("reset: %v", err)
	}
	if st := status(t, e); !st.NeedsSignIn {
		t.Fatalf("status %+v", st)
	}
	fc.allowReturns(accept)
	if err := e.CompleteReauth("code"); err != nil {
		t.Fatal(err)
	}
	if err := e.resetSession(rs, ""); err != nil {
		t.Fatal(err)
	}
	if st := status(t, e); st.State != StateConnected || st.NeedsSignIn {
		t.Fatalf("status %+v", st)
	}
}
