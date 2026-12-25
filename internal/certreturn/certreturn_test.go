package certreturn

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"
)

func TestRefusal(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   error
	}{
		{404, "404 page not found", ErrTooOld},
		{405, "", ErrTooOld},
		{403, `{"error":"x","reason":"sign-in"}`, ErrSignIn},
		{409, `{"error":"x","reason":"readmit"}`, ErrReadmit},
		{403, `{"error":"x","reason":"superseded"}`, ErrFinal},
		{403, `{"error":"x","reason":"revoked"}`, ErrFinal},
		{422, `{"error":"x","reason":"hardware-key"}`, nil},
		{429, `{"error":"x"}`, nil},
		{403, `{"error":"x","reason":"from the future"}`, nil},
		{502, "<html>", nil},
	} {
		if got := Refusal(c.status, c.body); !errors.Is(got, c.want) {
			t.Errorf("%d %s: %v, want %v", c.status, c.body, got, c.want)
		}
	}
}

func TestLoop(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	synctest.Test(t, func(t *testing.T) {
		errs := []error{errors.New("network"), ErrReadmit, ErrReadmit, nil}
		var at []time.Duration
		start := time.Now()
		if err := Loop(t.Context(), log, func(context.Context) error {
			at = append(at, time.Since(start))
			err := errs[0]
			errs = errs[1:]
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(at) != 4 || at[0] != 0 {
			t.Fatalf("attempts at %v", at)
		}
		if d := at[1]; d < retryFirst/2 || d > 2*retryFirst {
			t.Errorf("first retry after %v", d)
		}
		for i := 2; i < 4; i++ {
			if d := at[i] - at[i-1]; d < askEvery/2 || d > 2*askEvery {
				t.Errorf("retry %d after %v", i, d)
			}
		}
	})
	synctest.Test(t, func(t *testing.T) {
		if err := Loop(t.Context(), log, func(context.Context) error { return ErrFinal }); !errors.Is(err, ErrFinal) {
			t.Fatal(err)
		}
		n := 0
		if err := Loop(t.Context(), log, func(context.Context) error {
			if n++; n < 3 {
				return ErrTooOld // until the Control Plane is upgraded
			}
			return nil
		}); err != nil || n != 3 {
			t.Fatal(err, n)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if err := Loop(ctx, log, func(context.Context) error { return ErrSignIn }); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	})
}
