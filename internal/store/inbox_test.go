package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestInbox checks the inbox rules: open items first, resolve and reopen,
// the account that goes on delete, and the retention of resolved items.
func TestInbox(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			u, _ := newUser(t, s, ProviderGoogle, "g-inbox", "ada@example.com", true)

			add := func(it InboxItem) int64 {
				t.Helper()

				id, err := s.AddInboxItem(ctx, it)
				if err != nil {
					t.Fatal(err)
				}

				return id
			}

			first := add(InboxItem{
				Kind: InboxFeedback, Site: "gallery.keyforge.cards", Title: "gallery feedback",
				Body: "The search is slow.", AccountID: u.ID, FollowUp: "email",
				Fields:    []InboxField{{Name: "Page", Value: "https://gallery.keyforge.cards/"}},
				CreatedAt: t0,
			})
			second := add(InboxItem{
				Kind: InboxEmail, Title: "Hello", Body: "Hi", CreatedAt: t0.Add(time.Minute),
				AccountID: "00000000-0000-4000-8000-000000000000",
			})

			got, err := s.InboxItem(ctx, first)
			if err != nil || got.AccountID != u.ID || got.FollowUp != "email" ||
				len(got.Fields) != 1 || got.Fields[0].Value != "https://gallery.keyforge.cards/" ||
				got.Resolved() {
				t.Fatalf("item %+v, %v", got, err)
			}

			if got, _ := s.InboxItem(ctx, second); got.AccountID != "" || got.Fields == nil {
				t.Fatalf("an unknown account was kept, or no fields: %+v", got)
			}

			if _, err := s.InboxItem(ctx, second+100); !errors.Is(err, ErrNotFound) {
				t.Fatalf("unknown item: %v", err)
			}

			if err := s.ResolveInboxItem(ctx, second, u.ID, t0.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}

			if err := s.ResolveInboxItem(ctx, second+100, u.ID, t0); !errors.Is(err, ErrNotFound) {
				t.Fatalf("resolve an unknown item: %v", err)
			}

			all, err := s.InboxItems(ctx, InboxAll, 10)
			if err != nil || len(all) != 2 || all[0].ID != first || !all[1].Resolved() ||
				all[1].ResolvedBy != u.ID {
				t.Fatalf("all items %+v, %v", all, err)
			}

			if open, _ := s.InboxItems(ctx, InboxOpen, 10); len(open) != 1 || open[0].ID != first {
				t.Fatalf("open items %+v", open)
			}

			if done, _ := s.InboxItems(ctx, InboxDone, 10); len(done) != 1 || done[0].ID != second {
				t.Fatalf("resolved items %+v", done)
			}

			if n, err := s.OpenInboxCount(ctx); err != nil || n != 1 {
				t.Fatalf("open count %d, %v", n, err)
			}

			if mine, _ := s.InboxItemsFor(ctx, u.ID); len(mine) != 1 || mine[0].ID != first {
				t.Fatalf("items of the account %+v", mine)
			}

			// Reopen, then resolve again.
			if err := s.ResolveInboxItem(ctx, second, u.ID, time.Time{}); err != nil {
				t.Fatal(err)
			}

			if got, _ := s.InboxItem(ctx, second); got.Resolved() || got.ResolvedBy != "" {
				t.Fatalf("reopened item %+v", got)
			}

			if err := s.ResolveInboxItem(ctx, second, u.ID, t0.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}

			// A deleted account leaves the item without its account.
			if err := s.DeleteUser(ctx, u.ID); err != nil {
				t.Fatal(err)
			}

			if got, _ := s.InboxItem(ctx, first); got.AccountID != "" || got.Body == "" {
				t.Fatalf("item after the account delete %+v", got)
			}

			// A resolved item goes after the retention. An open item stays.
			if err := s.Cleanup(ctx, t0.Add(InboxRetention+2*time.Hour)); err != nil {
				t.Fatal(err)
			}

			if _, err := s.InboxItem(ctx, second); !errors.Is(err, ErrNotFound) {
				t.Fatalf("resolved item after retention: %v", err)
			}

			if _, err := s.InboxItem(ctx, first); err != nil {
				t.Fatalf("open item after retention: %v", err)
			}
		})
	}
}

// TestInboxSnooze checks that a snoozed item leaves the open list and the
// count until its date, and that a zero time wakes it.
func TestInboxSnooze(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()

			id, err := s.AddInboxItem(
				ctx,
				InboxItem{Kind: InboxEmail, Title: "Later", CreatedAt: t0},
			)
			if err != nil {
				t.Fatal(err)
			}

			until := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
			if err := s.SnoozeInboxItem(ctx, id, until); err != nil {
				t.Fatal(err)
			}

			if err := s.SnoozeInboxItem(ctx, id+100, until); !errors.Is(err, ErrNotFound) {
				t.Fatalf("snooze an unknown item: %v", err)
			}

			got, _ := s.InboxItem(ctx, id)
			if !got.SnoozedUntil.Equal(until) || !got.Snoozed(time.Now()) {
				t.Fatalf("snoozed item %+v", got)
			}

			if open, _ := s.InboxItems(ctx, InboxOpen, 10); len(open) != 0 {
				t.Fatalf("the open list has a snoozed item: %+v", open)
			}

			if n, _ := s.OpenInboxCount(ctx); n != 0 {
				t.Fatalf("open count %d with a snoozed item", n)
			}

			if sn, _ := s.InboxItems(ctx, InboxSnoozed, 10); len(sn) != 1 || sn[0].ID != id {
				t.Fatalf("snoozed list %+v", sn)
			}

			if got.Snoozed(until.Add(time.Second)) {
				t.Fatal("the item is still snoozed after its date")
			}

			if err := s.SnoozeInboxItem(ctx, id, time.Time{}); err != nil {
				t.Fatal(err)
			}

			if open, _ := s.InboxItems(ctx, InboxOpen, 10); len(open) != 1 {
				t.Fatalf("the woken item is not open: %+v", open)
			}

			if sn, _ := s.InboxItems(ctx, InboxSnoozed, 10); len(sn) != 0 {
				t.Fatalf("the snoozed list has a woken item: %+v", sn)
			}
		})
	}
}
