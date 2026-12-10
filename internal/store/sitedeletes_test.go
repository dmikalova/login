package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSiteDeletes(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			ada, bob := NewID(), NewID()

			due := func(at time.Time) []SiteDelete {
				t.Helper()

				var mine []SiteDelete

				rows, err := s.SiteDeletes(ctx, at, 1000)
				if err != nil {
					t.Fatal(err)
				}

				// A shared test database can have the rows of other runs.
				for _, r := range rows {
					if r.UserID == ada || r.UserID == bob {
						mine = append(mine, r)
					}
				}

				return mine
			}

			if err := s.AddSiteDeletes(ctx, ada, []string{"decks", "games"}, t0); err != nil {
				t.Fatal(err)
			}

			if err := s.AddSiteDeletes(
				ctx,
				bob,
				[]string{"decks"},
				t0.Add(time.Minute),
			); err != nil {
				t.Fatal(err)
			}

			if got := due(t0); len(got) != 2 || got[0].UserID != ada || got[0].Site != "decks" {
				t.Fatalf("due at t0: %+v", got)
			}

			fail := SiteDelete{
				UserID: ada, Site: "decks", Attempts: 1,
				NextAt: t0.Add(time.Hour), LastError: "status 503",
			}
			if err := s.FailSiteDelete(ctx, fail); err != nil {
				t.Fatal(err)
			}

			// A second add keeps the row and its attempts.
			if err := s.AddSiteDeletes(
				ctx,
				ada,
				[]string{"decks"},
				t0.Add(2*time.Minute),
			); err != nil {
				t.Fatal(err)
			}

			got := due(t0.Add(30 * time.Minute))
			if len(got) != 2 || got[0].Site != "games" || got[1].UserID != bob {
				t.Fatalf("due before the next try: %+v", got)
			}

			got = due(t0.Add(time.Hour))
			if len(got) != 3 || got[2].UserID != ada || got[2].Attempts != 1 ||
				got[2].LastError != "status 503" || !got[2].CreatedAt.Equal(t0) {
				t.Fatalf("due after the next try: %+v", got)
			}

			for _, d := range got {
				if err := s.FinishSiteDelete(ctx, d.UserID, d.Site); err != nil {
					t.Fatal(err)
				}
			}

			if got := due(t0.Add(time.Hour)); len(got) != 0 {
				t.Fatalf("rows after finish: %+v", got)
			}

			if err := s.FailSiteDelete(ctx, fail); !errors.Is(err, ErrNotFound) {
				t.Fatalf("fail of a finished delete: %v", err)
			}
		})
	}
}
