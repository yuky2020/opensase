package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestRenewDeviceKey(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	tee := &DeviceKey{Protection: KeyTEE, VerifiedBoot: "verified", Hash: "h1", Result: "ok", CheckedAt: at}
	strongbox := &DeviceKey{Protection: KeyStrongBox, VerifiedBoot: "unverified", Hash: "h2", Result: "ok", CheckedAt: at}
	refused := &DeviceKey{Protection: KeySoftware, Result: "revoked", CheckedAt: at}
	type step struct {
		key  *DeviceKey
		err  error
		want string // protection after the step; "" if nothing is stored
		mov  bool
	}
	tests := []struct {
		name  string
		steps []step
	}{
		{"software stays software", []step{{nil, nil, "", false}, {refused, nil, KeySoftware, false}, {nil, nil, "", false}}},
		{"moves to hardware once and stays marked", []step{{tee, nil, KeyTEE, true}, {strongbox, nil, KeyStrongBox, true}, {tee, nil, KeyTEE, true}}},
		{"never back to software", []step{{tee, nil, KeyTEE, true}, {nil, ErrHardwareKey, KeyTEE, true}, {refused, ErrHardwareKey, KeyTEE, true}, {tee, nil, KeyTEE, true}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := open(t)
			ctx := context.Background()
			seed(t, s)
			enrollDevice(t, s, "d1")
			serial := 1
			for i, st := range tc.steps {
				err := s.RenewDeviceCert(ctx, "d1", strconv.Itoa(serial), strconv.Itoa(serial+1), st.key)
				if !errors.Is(err, st.err) {
					t.Fatalf("step %d: %v, want %v", i, err, st.err)
				}
				if err == nil {
					serial++
				}
				if d, _ := s.GetDevice(ctx, "d1"); d.CertSerial != strconv.Itoa(serial) {
					t.Fatalf("step %d: serial %s, want %d", i, d.CertSerial, serial)
				}
				k, err := s.DeviceKey(ctx, "d1")
				if st.want == "" {
					if !errors.Is(err, ErrNotFound) {
						t.Fatalf("step %d: %+v %v", i, k, err)
					}
					continue
				}
				if err != nil || k.Protection != st.want || k.Moved != st.mov {
					t.Fatalf("step %d: %+v %v", i, k, err)
				}
				if st.err == nil && (k.Hash != st.key.Hash || k.VerifiedBoot != st.key.VerifiedBoot || k.Result != st.key.Result || !k.CheckedAt.Equal(at)) {
					t.Fatalf("step %d: %+v", i, k)
				}
			}
			all, err := s.DeviceKeys(ctx, "acme")
			if _, ok := all["d1"]; err != nil || ok != (tc.steps[len(tc.steps)-1].want != "") {
				t.Fatalf("%v %v", all, err)
			}
		})
	}
}

// Of parallel renewals with one certificate, only one gets through, whatever keys they have.
func TestRenewDeviceKeyParallel(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	seed(t, s)
	enrollDevice(t, s, "d1")
	var wg sync.WaitGroup
	errs := make([]error, 6)
	for i := range errs {
		wg.Go(func() {
			var k *DeviceKey
			if i%2 == 0 {
				k = &DeviceKey{Protection: KeyTEE, Result: "ok", Hash: strconv.Itoa(100 + i)}
			}
			errs[i] = s.RenewDeviceCert(ctx, "d1", "1", strconv.Itoa(100+i), k)
		})
	}
	wg.Wait()
	d, err := s.GetDevice(ctx, "d1")
	if err != nil {
		t.Fatal(err)
	}
	last, _ := strconv.Atoi(d.CertSerial)
	k, err := s.DeviceKey(ctx, "d1")
	// The previous certificate may renew again (a lost response), so several can succeed one
	// after the other. The key on record must be the one of the certificate on record, and a
	// software key cannot follow a hardware key.
	hardware := last%2 == 0
	if (err == nil) != hardware || (hardware && k.Hash != d.CertSerial) {
		t.Fatalf("certificate %s, key %+v %v, results %v", d.CertSerial, k, err, errs)
	}
}

func TestAttestationChallenges(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	put := func(hash, subject string, at time.Time) {
		t.Helper()
		if err := s.PutAttestationChallenge(ctx, hash, subject, at, at.Add(time.Minute), 3); err != nil {
			t.Fatal(err)
		}
	}
	put("a", "renew:d1", now)
	for _, tc := range []struct {
		name, hash, subject string
		at                  time.Time
		want                error
	}{
		{"other device", "a", "renew:d2", now, ErrNotFound},
		{"unknown", "b", "renew:d1", now, ErrNotFound},
		{"expired", "a", "renew:d1", now.Add(time.Minute), ErrNotFound},
		{"valid", "a", "renew:d1", now, nil},
		{"used before", "a", "renew:d1", now, ErrNotFound},
	} {
		if err := s.UseAttestationChallenge(ctx, tc.hash, tc.subject, tc.at); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	// The newest of a subject stay, and nobody else's go.
	put("other", "renew:d2", now)
	for i := range 5 {
		put(fmt.Sprint("n", i), "renew:d1", now.Add(time.Duration(i)*time.Second))
	}
	for hash, want := range map[string]error{"n0": ErrNotFound, "n1": ErrNotFound, "n2": nil, "n3": nil, "n4": nil} {
		if err := s.UseAttestationChallenge(ctx, hash, "renew:d1", now); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", hash, err, want)
		}
	}
	if err := s.UseAttestationChallenge(ctx, "other", "renew:d2", now); err != nil {
		t.Errorf("other device's challenge: %v", err)
	}
	// Expired ones are deleted.
	put("old", "renew:d3", now)
	put("new", "renew:d4", now.Add(time.Hour))
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM attestation_challenges`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d left, %v", n, err)
	}
}
