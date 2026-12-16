package store

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestRiskLists(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		at := time.Unix(1_800_000_000, 0)
		for _, l := range []RiskList{
			{Name: "nrd", Day: "2026-12-13", Hashes: []uint64{1, 5}, FetchedAt: at},
			{Name: "nrd", Day: "2026-12-14", Hashes: []uint64{2}, FetchedAt: at},
			{Name: "nrd", Day: "2026-12-15", Hashes: []uint64{3, 4}, FetchedAt: at},
			{Name: "popular", Day: "2026-12-15", Hashes: []uint64{9}, FetchedAt: at},
		} {
			if err := s.PutRiskList(ctx, l); err != nil {
				t.Fatal(err)
			}
		}
		// Replace a day.
		if err := s.PutRiskList(ctx, RiskList{Name: "nrd", Day: "2026-12-14", Hashes: []uint64{2, 7}, FetchedAt: at}); err != nil {
			t.Fatal(err)
		}
		days, err := s.RiskListDays(ctx, "nrd")
		if err != nil || !slices.Equal(days, []string{"2026-12-13", "2026-12-14", "2026-12-15"}) {
			t.Fatalf("RiskListDays = %v %v", days, err)
		}
		got, err := s.RiskLists(ctx, "nrd", "2026-12-14")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || got[0].Day != "2026-12-14" || !slices.Equal(got[0].Hashes, []uint64{2, 7}) || !got[1].FetchedAt.Equal(at) {
			t.Fatalf("RiskLists = %+v", got)
		}
		if err := s.PruneRiskLists(ctx, "nrd", "2026-12-14"); err != nil {
			t.Fatal(err)
		}
		days, _ = s.RiskListDays(ctx, "nrd")
		if !slices.Equal(days, []string{"2026-12-14", "2026-12-15"}) {
			t.Fatalf("after prune: %v", days)
		}
		pop, _ := s.RiskLists(ctx, "popular", "")
		if len(pop) != 1 || !slices.Equal(pop[0].Hashes, []uint64{9}) {
			t.Fatalf("popular = %+v", pop)
		}
	})
}
