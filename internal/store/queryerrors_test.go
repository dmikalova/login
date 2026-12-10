package store

import (
	"context"
	"testing"
	"time"
)

func TestQueryErrors(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			decks := "decks.keyforge.cards"
			unknown := `unknown field "hosue"`

			add := func(day time.Time, count int, example string) {
				t.Helper()

				if err := s.AddQueryErrors(ctx, []QueryError{{
					Day: day, Site: decks, Message: unknown, Field: "hosue",
					Count: count, Example: example,
				}}); err != nil {
					t.Fatal(err)
				}
			}

			add(t0, 2, "hosue:dis")
			add(t0.Add(time.Hour), 3, "hosue:logos")
			add(t0.AddDate(0, 0, -1), 1, "hosue:mars")

			rows, err := s.QueryErrors(ctx, t0)
			if err != nil {
				t.Fatal(err)
			}

			if len(rows) != 1 || rows[0].Count != 5 || rows[0].Example != "hosue:logos" {
				t.Fatalf("the counts of one day add up and keep the last example: %+v", rows)
			}

			if err := s.Cleanup(ctx, t0.Add(QueryErrorRetention)); err != nil {
				t.Fatal(err)
			}

			rows, err = s.QueryErrors(ctx, t0.AddDate(0, 0, -1))
			if err != nil {
				t.Fatal(err)
			}

			if len(rows) != 1 || !rows[0].Day.Equal(Day(t0)) {
				t.Fatalf("cleanup keeps QueryErrorRetention of rows: %+v", rows)
			}
		})
	}
}
